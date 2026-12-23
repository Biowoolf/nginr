//! Модульные тесты gRPC (перенесены из старого `grpc.rs` без изменения сценариев).

use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use super::*;
use rustls::pki_types::{pem::PemObject, CertificateDer, PrivateKeyDer};
use rustls::version::{TLS12, TLS13};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_util::sync::CancellationToken;

struct Door {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
    /// Адреса, с которых приходили TCP-подключения (для grpc_bind).
    peers: Arc<Mutex<Vec<SocketAddr>>>,
    accepts: Arc<AtomicU32>,
    closed: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Door {
    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

#[derive(Clone)]
enum Job {
    Reply(Bytes),
    ReadReset,
    HeadersThenReset(Bytes),
    /// Ответить и закрыть всю TCP-соединение без GOAWAY (как idle-обрыв).
    ReplyThenClose(Bytes),
    /// Ответить, отправить GOAWAY NO_ERROR и дать соединению закрыться штатно.
    ReplyThenGoAway(Bytes),
    /// Первый запрос за всё время теста сбросить, остальные обслужить.
    FirstResetThenReply {
        payload: Bytes,
        reset: Arc<AtomicBool>,
    },
    /// Первый запрос за всё время теста оставить без ответа, остальные обслужить.
    FirstStallThenReply {
        payload: Bytes,
        stalled: Arc<AtomicBool>,
    },
    /// `/slow` отдаёт тело в два приёма, `/reset` рвёт свой поток на том же соединении.
    SlowAndReset,
    /// `/slow` висит без ответа, `/reset` рвёт свой поток, остальные пути отвечают.
    HoldSlowResetFresh,
    /// Ответ с заданным HTTP-статусом и произвольными заголовками (для
    /// grpc_intercept_errors/hide/pass/ignore тестов).
    CustomReply {
        status: u16,
        headers: Vec<(String, String)>,
        payload: Bytes,
    },
}

async fn h2_peer(job: Job) -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicU32::new(0));
    let closed = Arc::new(AtomicU32::new(0));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let seen = Arc::clone(&hits);
    let opened = Arc::clone(&accepts);
    let done = Arc::clone(&closed);
    let seen_peers = Arc::clone(&peers);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((socket, peer)) = accepted else { break };
            seen_peers
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(peer);
            opened.fetch_add(1, Ordering::SeqCst);
            let job = job.clone();
            let hits = Arc::clone(&seen);
            let closed = Arc::clone(&done);
            tokio::spawn(async move {
                let mut connection = match h2::server::handshake(socket).await {
                    Ok(conn) => conn,
                    Err(_) => {
                        closed.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                };
                let finish = Arc::new(tokio::sync::Notify::new());
                let mut finish_armed = false;
                let mut reply_done = false;
                let mut close_after_flush = false;
                loop {
                    tokio::select! {
                        () = finish.notified(), if finish_armed => {
                            finish_armed = false;
                            reply_done = true;
                            if matches!(job, Job::ReplyThenGoAway(_)) {
                                connection.graceful_shutdown();
                            } else {
                                // Даём h2 выгрузить уже поставленные в очередь кадры
                                // ответа в сокет, после чего рвём TCP.
                                close_after_flush = true;
                            }
                        }
                        () = async {
                            if close_after_flush {
                                sleep(Duration::from_millis(100)).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        }, if close_after_flush => {
                            break;
                        }
                        next = connection.accept() => {
                            let Some(Ok((request, respond))) = next else {
                                break;
                            };
                            let job = job.clone();
                            let hits = Arc::clone(&hits);
                            let closing = matches!(
                                job,
                                Job::ReplyThenClose(_) | Job::ReplyThenGoAway(_)
                            );
                            if reply_done {
                                // Закрываемся: новые потоки уже не обслуживаем.
                                let mut respond = respond;
                                respond.send_reset(h2::Reason::REFUSED_STREAM);
                                continue;
                            }
                            if closing {
                                finish_armed = true;
                                let finish = Arc::clone(&finish);
                                tokio::spawn(async move {
                                    serve_one(request, respond, job, hits).await;
                                    finish.notify_one();
                                });
                            } else {
                                tokio::spawn(async move {
                                    serve_one(request, respond, job, hits).await;
                                });
                            }
                        }
                    }
                }
                closed.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    Door {
        addr,
        hits,
        peers,
        accepts,
        closed,
        shutdown,
        task,
    }
}

async fn serve_one(
    request: Request<h2::RecvStream>,
    mut respond: h2::server::SendResponse<Bytes>,
    job: Job,
    hits: Arc<Mutex<Vec<String>>>,
) {
    let (parts, mut body) = request.into_parts();
    hits.lock()
        .unwrap_or_else(|err| err.into_inner())
        .push(describe(&parts));
    while let Some(chunk) = body.data().await {
        let Ok(chunk) = chunk else { break };
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    match job {
        Job::Reply(payload) => {
            send_reply(respond, payload);
        }
        Job::ReplyThenClose(payload) | Job::ReplyThenGoAway(payload) => {
            send_reply(respond, payload);
        }
        Job::FirstResetThenReply { payload, reset } => {
            if reset.swap(true, Ordering::SeqCst) {
                send_reply(respond, payload);
            } else {
                respond.send_reset(h2::Reason::INTERNAL_ERROR);
            }
        }
        Job::FirstStallThenReply { payload, stalled } => {
            if stalled.swap(true, Ordering::SeqCst) {
                send_reply(respond, payload);
            } else {
                // Держим поток открытым без ответа, чтобы nginr словил read_timeout.
                tokio::spawn(async move {
                    let _hold = respond;
                    sleep(Duration::from_secs(30)).await;
                });
            }
        }
        Job::ReadReset => {
            respond.send_reset(h2::Reason::INTERNAL_ERROR);
        }
        Job::HeadersThenReset(payload) => {
            let response = Response::builder().status(200).body(()).unwrap();
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            let _ = send.send_data(payload, false);
            // Сначала кадры ответа уходят в сокет, потом сброс потока.
            tokio::task::yield_now().await;
            send.send_reset(h2::Reason::CANCEL);
        }
        Job::SlowAndReset => {
            if parts.uri.path() == "/slow" {
                let response = Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap();
                let Ok(mut send) = respond.send_response(response, false) else {
                    return;
                };
                if send
                    .send_data(Bytes::from_static(b"part-one"), false)
                    .is_err()
                {
                    return;
                }
                sleep(Duration::from_millis(300)).await;
                let _ = send.send_data(Bytes::from_static(b"part-two"), false);
                let mut trailers = HeaderMap::new();
                trailers.insert(
                    HeaderName::from_static("grpc-status"),
                    HeaderValue::from_static("0"),
                );
                let _ = send.send_trailers(trailers);
            } else {
                respond.send_reset(h2::Reason::INTERNAL_ERROR);
            }
        }
        Job::HoldSlowResetFresh => match parts.uri.path() {
            "/slow" => {
                // Ответа не будет: запрос упрётся в read_timeout уже после того,
                // как поколение этого соединения вытеснено соседним /reset.
                tokio::spawn(async move {
                    let _hold = respond;
                    sleep(Duration::from_secs(30)).await;
                });
            }
            "/reset" => {
                respond.send_reset(h2::Reason::INTERNAL_ERROR);
            }
            _ => send_reply(respond, Bytes::from_static(b"fresh-body")),
        },
        Job::CustomReply {
            status,
            headers,
            payload,
        } => {
            let mut response = Response::builder().status(status);
            for (name, value) in &headers {
                response = response.header(name.as_str(), value.as_str());
            }
            let Ok(response) = response.body(()) else {
                return;
            };
            let Ok(mut send) = respond.send_response(response, false) else {
                return;
            };
            if send.send_data(payload, false).is_err() {
                return;
            }
            let mut trailers = HeaderMap::new();
            trailers.insert(
                HeaderName::from_static("grpc-status"),
                HeaderValue::from_static("0"),
            );
            let _ = send.send_trailers(trailers);
        }
    }
}

fn send_reply(mut respond: h2::server::SendResponse<Bytes>, payload: Bytes) {
    let response = Response::builder()
        .status(200)
        .header("content-type", "application/grpc")
        .header("x-show", "visible")
        .header("x-hide", "nope")
        .body(())
        .unwrap();
    let Ok(mut send) = respond.send_response(response, false) else {
        return;
    };
    if send.send_data(payload, false).is_err() {
        return;
    }
    let mut trailers = HeaderMap::new();
    trailers.insert(
        HeaderName::from_static("grpc-status"),
        HeaderValue::from_static("0"),
    );
    let _ = send.send_trailers(trailers);
}

fn describe(parts: &hyper::http::request::Parts) -> String {
    let mut lines = vec![format!("{} {}", parts.method, parts.uri.path())];
    for (name, value) in parts.headers.iter() {
        if name.as_str().eq_ignore_ascii_case("authorization") {
            lines.push("authorization: yes".to_string());
            continue;
        }
        let text = value.to_str().unwrap_or("");
        lines.push(format!("{name}: {text}"));
    }
    lines.join("\n")
}

async fn accept_drop() -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicU32::new(0));
    let closed = Arc::new(AtomicU32::new(0));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let opened = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else { break };
            opened.fetch_add(1, Ordering::SeqCst);
            let _ = socket.shutdown().await;
            drop(socket);
        }
    });
    Door {
        addr,
        hits,
        peers: Arc::new(Mutex::new(Vec::new())),
        accepts,
        closed,
        shutdown,
        task,
    }
}

async fn stall() -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicU32::new(0));
    let closed = Arc::new(AtomicU32::new(0));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let opened = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((socket, _)) = accepted else { break };
            opened.fetch_add(1, Ordering::SeqCst);
            let stop = stop.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = sleep(Duration::from_secs(30)) => {}
                }
                drop(socket);
            });
        }
    });
    Door {
        addr,
        hits,
        peers: Arc::new(Mutex::new(Vec::new())),
        accepts,
        closed,
        shutdown,
        task,
    }
}

async fn hold_headers() -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicU32::new(0));
    let closed = Arc::new(AtomicU32::new(0));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let opened = Arc::clone(&accepts);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((socket, _)) = accepted else { break };
            opened.fetch_add(1, Ordering::SeqCst);
            let stop = stop.clone();
            tokio::spawn(async move {
                let mut connection = match h2::server::handshake(socket).await {
                    Ok(conn) => conn,
                    Err(_) => return,
                };
                if let Some(Ok((request, _respond))) = connection.accept().await {
                    drop(request);
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = sleep(Duration::from_secs(30)) => {}
                    }
                }
            });
        }
    });
    Door {
        addr,
        hits,
        peers: Arc::new(Mutex::new(Vec::new())),
        accepts,
        closed,
        shutdown,
        task,
    }
}

struct Running {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn boot(text: &str) -> Self {
        Self::boot_watched(text).await.0
    }

    /// То же, что `boot`, но возвращает клон `Grpc`, чтобы тест мог смотреть
    /// внутренние счётчики/поколения пула этого сервера.
    async fn boot_watched(text: &str) -> (Self, Grpc, crate::config::Config) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let grpc = config.sites[0].locations[0].grpc.clone().unwrap();
        let metrics_config = config.clone();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        (
            Self {
                addr,
                shutdown,
                task,
            },
            grpc,
            metrics_config,
        )
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

fn conf(listen: &str, extra: &str, location: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\ngrpc_connect_timeout 2s;\ngrpc_read_timeout 2s;\ngrpc_send_timeout 2s;\n{extra}\nserver {{\nlisten {listen};\nlocation / {{\n{location}\n}}\n}}\n}}\n"
    )
}

async fn ask(addr: SocketAddr, request: &str) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    let buf = timeout(
        Duration::from_secs(8),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap_or_else(|_| Ok(Vec::new()))
    .unwrap_or_default();
    String::from_utf8_lossy(&buf).into_owned()
}

/// Читает из уже открытого HTTP/1.1-сокета, пока в ответе не появится `needle`.
async fn read_until_contains(socket: &mut TcpStream, needle: &str, limit: Duration) -> String {
    let deadline = Instant::now() + limit;
    let mut buf = Vec::new();
    loop {
        if String::from_utf8_lossy(&buf).contains(needle) {
            return String::from_utf8_lossy(&buf).into_owned();
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return String::from_utf8_lossy(&buf).into_owned();
        }
        let mut chunk = [0u8; 4096];
        match timeout(left, socket.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) => return String::from_utf8_lossy(&buf).into_owned(),
            Ok(Ok(read)) => buf.extend_from_slice(&chunk[..read]),
            Ok(Err(_)) => return String::from_utf8_lossy(&buf).into_owned(),
        }
    }
}

fn post(path: &str, body: &str) -> String {
    format!(
        "POST {path} HTTP/1.1\r\nHost: t\r\nConnection: close, X-Drop\r\nX-Drop: secret\r\nKeep-Alive: timeout=5\r\nX-Keep: yes\r\nAuthorization: secret\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
}

fn seen(door: &Door) -> String {
    door.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .join("\n---\n")
}

/// Дождаться, пока hyper-клиент обработает GOAWAY/FIN тестового пира.
/// Без этого второй запрос мог попасть в гонку с доставкой кадра GOAWAY:
/// пул ещё считал соединение готовым, а сервер уже отвергал новый поток.
async fn wait_mock_closed(mock: &Door) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while mock.closed.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "апстрим не закрыл соединение");
        sleep(Duration::from_millis(10)).await;
    }
    // closed выставляется серверным connection task после отправки FIN;
    // даём клиентскому connection task обработать его и закрыть sender.
    sleep(Duration::from_millis(50)).await;
}

#[tokio::test]
async fn grpc_pass_sends_one_http2_request_and_returns_the_body() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0 http2",
        "",
        &format!(
            "grpc_set_header X-Real $remote_addr;\ngrpc_hide_header X-Hide;\ngrpc_pass grpc://{};",
            mock.addr
        ),
    ))
    .await;
    let http1 = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    let lower = http1.to_ascii_lowercase();
    assert!(lower.contains("200"), "{http1}");
    assert_eq!(http1.matches("pong-body").count(), 1, "{http1}");
    assert!(lower.contains("x-show"), "{http1}");
    assert!(!lower.contains("x-hide"), "{http1}");
    assert!(!lower.contains("nope"), "{http1}");
    let head = seen(&mock);
    assert_eq!(head.matches("POST").count(), 1, "{head}");
    assert!(head.contains("POST /demo.Svc/Call"), "{head}");
    assert!(head.contains("content-type: application/grpc"), "{head}");
    assert!(head.contains(&format!("host: {}", mock.addr)), "{head}");
    assert!(head.contains("x-keep: yes"), "{head}");
    assert!(head.contains("x-real: 127.0.0.1"), "{head}");
    assert!(head.contains("authorization: yes"), "{head}");
    assert!(!head.contains("x-drop"), "{head}");
    assert!(!head.contains("keep-alive"), "{head}");
    assert!(!head.contains("secret"), "{head}");
    let (body, status) = h2_call(running.addr).await;
    assert_eq!(body, b"pong-body");
    assert_eq!(status.as_deref(), Some("0"));
    assert_eq!(seen(&mock).matches("POST").count(), 2, "{}", seen(&mock));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpc_reuses_one_upstream_connection_for_sequential_calls() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"pooled-body"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;

    for call in 1..=2 {
        let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
        assert!(
            response.contains("200") && response.contains("pooled-body"),
            "вызов {call}: {response}"
        );
    }
    let requests: Vec<String> = (0..8).map(|_| post("/demo.Svc/Call", "ping")).collect();
    let parallel =
        futures_util::future::join_all(requests.iter().map(|request| ask(running.addr, request)))
            .await;
    for (index, response) in parallel.iter().enumerate() {
        assert!(
            response.contains("200") && response.contains("pooled-body"),
            "параллельный вызов {index}: {response}"
        );
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "последовательные и параллельные вызовы должны использовать одно соединение с апстримом"
    );
    assert_eq!(seen(&mock).matches("POST").count(), 10);

    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cold_parallel_grpc_calls_share_one_tcp_connection() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"cold-body"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    // Ни одного прогрева: все вызовы стартуют, когда в пуле ещё нет соединения.
    let requests: Vec<String> = (0..16).map(|_| post("/demo.Svc/Cold", "ping")).collect();
    let responses =
        futures_util::future::join_all(requests.iter().map(|request| ask(running.addr, request)))
            .await;
    for (index, response) in responses.iter().enumerate() {
        assert!(
            response.contains("200") && response.contains("cold-body"),
            "холодный вызов {index}: {response}"
        );
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "холодный параллельный старт должен открыть ровно одно TCP-соединение"
    );
    assert_eq!(seen(&mock).matches("POST").count(), 16);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn cold_parallel_calls_to_stalled_upstream_respect_connect_timeout() {
    let quiet = stall().await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 1s; grpc_read_timeout 8s; grpc_send_timeout 8s;",
        &format!("grpc_pass grpc://{};", quiet.addr),
    ))
    .await;
    // 12 одновременных холодных вызовов к апстриму, который принимает TCP,
    // но не отвечает. Каждый должен уложиться примерно в connect_timeout,
    // а не ждать, пока предыдущий в очереди gate исчерпает свой таймаут.
    let requests: Vec<String> = (0..12).map(|_| post("/demo.Svc/Call", "ping")).collect();
    let responses =
        futures_util::future::join_all(requests.iter().map(|request| ask(running.addr, request)))
            .await;
    for (index, response) in responses.iter().enumerate() {
        assert!(
            response.contains("504"),
            "холодный вызов {index}: {response}"
        );
    }
    running.stop().await;
    quiet.stop().await;
}

#[tokio::test]
async fn grpc_recovers_after_upstream_sends_goaway_on_idle_connection() {
    let mock = h2_peer(Job::ReplyThenGoAway(Bytes::from_static(b"before-goaway"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        first.contains("200") && first.contains("before-goaway"),
        "вызов 1: {first}"
    );
    wait_mock_closed(&mock).await;
    let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        second.contains("200") && second.contains("before-goaway"),
        "вызов 2: {second}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "после GOAWAY следующий вызов должен открыть новое TCP-соединение"
    );
    assert_eq!(seen(&mock).matches("POST").count(), 2, "{}", seen(&mock));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpc_recovers_after_upstream_closes_idle_tcp_connection() {
    let mock = h2_peer(Job::ReplyThenClose(Bytes::from_static(b"before-close"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        first.contains("200") && first.contains("before-close"),
        "{first}"
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while mock.closed.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "апстрим не закрыл соединение");
        sleep(Duration::from_millis(10)).await;
    }
    // Дать hyper обработать FIN, чтобы пул увидел закрытый sender.
    sleep(Duration::from_millis(50)).await;
    let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        second.contains("200") && second.contains("before-close"),
        "{second}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "после обрыва idle-соединения нужен новый TCP-коннект"
    );
    assert_eq!(seen(&mock).matches("POST").count(), 2, "{}", seen(&mock));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpc_recovers_after_first_stream_error_and_after_timeout() {
    let reset = h2_peer(Job::FirstResetThenReply {
        payload: Bytes::from_static(b"after-reset"),
        reset: Arc::new(AtomicBool::new(false)),
    })
    .await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", reset.addr),
    ))
    .await;
    let failed = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(failed.contains("502") || failed.contains("504"), "{failed}");
    assert!(!failed.contains("after-reset"), "{failed}");
    let next = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        next.contains("200") && next.contains("after-reset"),
        "после сброса потока: {next}"
    );
    assert_eq!(
        reset.accepts.load(Ordering::SeqCst),
        2,
        "после evict ошибка одного потока не должна ломать пул навсегда"
    );
    running.stop().await;
    reset.stop().await;

    let stalled = h2_peer(Job::FirstStallThenReply {
        payload: Bytes::from_static(b"after-stall"),
        stalled: Arc::new(AtomicBool::new(false)),
    })
    .await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", stalled.addr),
    ))
    .await;
    let timed_out = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(timed_out.contains("504"), "{timed_out}");
    assert!(!timed_out.contains("after-stall"), "{timed_out}");
    let next = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        next.contains("200") && next.contains("after-stall"),
        "после таймаута потока: {next}"
    );
    assert_eq!(
        stalled.accepts.load(Ordering::SeqCst),
        2,
        "после таймаута и evict следующий вызов должен открыть новое соединение"
    );
    running.stop().await;
    stalled.stop().await;
}

#[tokio::test]
async fn stream_reset_does_not_break_a_concurrent_response() {
    let mock = h2_peer(Job::SlowAndReset).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let mut slow = TcpStream::connect(running.addr).await.unwrap();
    slow.write_all(post("/slow", "ping").as_bytes())
        .await
        .unwrap();
    let prefix = read_until_contains(&mut slow, "part-one", Duration::from_secs(5)).await;
    assert!(prefix.contains("part-one"), "нет первой части: {prefix}");

    // Соседний поток на том же HTTP/2-соединении получает RST_STREAM.
    let reset = ask(running.addr, &post("/reset", "ping")).await;
    assert!(reset.contains("502") || reset.contains("504"), "{reset}");
    assert!(!reset.contains("part-two"), "{reset}");

    let rest = read_until_contains(&mut slow, "part-two", Duration::from_secs(5)).await;
    assert!(
        rest.contains("part-two"),
        "сброс соседнего потока оборвал уже начатый ответ: {rest}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "оба потока должны были идти по одному соединению"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn pool_counters_record_opens_and_reuses() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"counted-body"))).await;
    let (running, grpc, config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let before: serde_json::Value = serde_json::from_str(&crate::metrics::snapshot_json(
        &crate::extra::Live::new(),
        &config,
    ))
    .unwrap();
    let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        first.contains("200") && first.contains("counted-body"),
        "{first}"
    );
    let after_first = grpc.pool.snapshot();
    assert_eq!(after_first.opens, 1, "{after_first:?}");
    assert_eq!(after_first.reuses, 0, "{after_first:?}");
    assert_eq!(after_first.evictions, 0, "{after_first:?}");
    assert_eq!(after_first.attempts_total, 1, "{after_first:?}");
    assert_eq!(after_first.retries_total, 0, "{after_first:?}");
    assert_eq!(after_first.responses_total, 1, "{after_first:?}");
    assert_eq!(after_first.connect_count, 1, "{after_first:?}");
    assert_eq!(after_first.connect_failures, 0, "{after_first:?}");
    assert_eq!(after_first.connect_timeouts, 0, "{after_first:?}");
    assert_eq!(after_first.send_failures, 0, "{after_first:?}");
    assert_eq!(after_first.send_timeouts, 0, "{after_first:?}");
    assert_eq!(after_first.headers_count, 1, "{after_first:?}");
    assert!(after_first.connect_micros_total > 0, "{after_first:?}");
    assert!(after_first.headers_micros_total > 0, "{after_first:?}");

    let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        second.contains("200") && second.contains("counted-body"),
        "{second}"
    );
    let stats = grpc.pool.snapshot();
    assert_eq!(stats.opens, 1, "{stats:?}");
    assert_eq!(stats.reuses, 1, "{stats:?}");
    assert_eq!(stats.evictions, 0, "{stats:?}");
    assert_eq!(stats.evicted_stale, 0, "{stats:?}");
    assert_eq!(stats.idle_expired, 0, "{stats:?}");
    assert_eq!(stats.idle_closed, 0, "{stats:?}");
    assert_eq!(stats.attempts_total, 2, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 2, "{stats:?}");
    assert_eq!(
        stats.connect_count, 1,
        "reuse не добавляет connect: {stats:?}"
    );
    assert_eq!(stats.headers_count, 2, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);

    // Метрики берут те же реальные счётчики пула, а не нули-заглушки.
    let live = crate::extra::Live::new();
    let json: serde_json::Value =
        serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
    let pools = json["grpc_pools"].as_array().unwrap();
    assert_eq!(pools.len(), 1, "{json}");
    assert_eq!(pools[0]["opens"].as_u64(), Some(1), "{json}");
    assert_eq!(pools[0]["reuses"].as_u64(), Some(1), "{json}");
    assert_eq!(pools[0]["evictions"].as_u64(), Some(0), "{json}");
    assert_eq!(pools[0]["addrs"].as_u64(), Some(1), "{json}");
    assert_eq!(pools[0]["opens"], grpc.pool_snapshot().opens);
    assert_eq!(pools[0]["reuses"], grpc.pool_snapshot().reuses);
    for (field, expected) in [
        ("attempts_total", stats.attempts_total),
        ("retries_total", stats.retries_total),
        ("responses_total", stats.responses_total),
        ("connect_count", stats.connect_count),
        ("connect_failures", stats.connect_failures),
        ("connect_timeouts", stats.connect_timeouts),
        ("send_failures", stats.send_failures),
        ("send_timeouts", stats.send_timeouts),
        ("headers_count", stats.headers_count),
        ("connect_micros_total", stats.connect_micros_total),
        ("headers_micros_total", stats.headers_micros_total),
    ] {
        assert_eq!(pools[0][field].as_u64(), Some(expected), "{field}: {json}");
    }

    // Гистограммы фаз gRPC наполняются теми же реальными запросами.
    for (name, minimum) in [
        ("grpc_connect_duration_ms", 1),
        ("grpc_headers_duration_ms", 2),
        ("grpc_body_duration_ms", 2),
    ] {
        let before_count = before["histograms"][name]["count"].as_u64().unwrap();
        let after_count = json["histograms"][name]["count"].as_u64().unwrap();
        assert!(
            after_count >= before_count + minimum,
            "{name}: before={before}, after={json}"
        );
    }

    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn pool_counters_record_eviction_after_goaway() {
    let mock = h2_peer(Job::ReplyThenGoAway(Bytes::from_static(b"goaway-counted"))).await;
    let (running, grpc, _config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let first = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        first.contains("200") && first.contains("goaway-counted"),
        "{first}"
    );
    let after_first = grpc.pool.snapshot();
    assert_eq!(after_first.opens, 1, "{after_first:?}");
    assert_eq!(after_first.evictions, 0, "{after_first:?}");

    wait_mock_closed(&mock).await;
    let second = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        second.contains("200") && second.contains("goaway-counted"),
        "{second}"
    );
    let stats = grpc.pool.snapshot();
    assert_eq!(stats.opens, 2, "{stats:?}");
    assert_eq!(stats.evictions, 1, "{stats:?}");
    assert_eq!(stats.idle_closed, 1, "{stats:?}");
    assert_eq!(stats.evicted_stale, 0, "{stats:?}");
    assert_eq!(stats.reuses, 0, "{stats:?}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn pool_counters_record_eviction_after_stream_error() {
    let mock = h2_peer(Job::FirstResetThenReply {
        payload: Bytes::from_static(b"after-reset-counted"),
        reset: Arc::new(AtomicBool::new(false)),
    })
    .await;
    let (running, grpc, _config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let failed = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(failed.contains("502") || failed.contains("504"), "{failed}");
    let after_error = grpc.pool.snapshot();
    assert_eq!(after_error.opens, 1, "{after_error:?}");
    assert_eq!(after_error.evictions, 1, "{after_error:?}");
    assert_eq!(after_error.evicted_stale, 0, "{after_error:?}");

    let next = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        next.contains("200") && next.contains("after-reset-counted"),
        "{next}"
    );
    let stats = grpc.pool.snapshot();
    assert_eq!(stats.opens, 2, "{stats:?}");
    assert_eq!(stats.evictions, 1, "{stats:?}");
    assert_eq!(stats.evicted_stale, 0, "{stats:?}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn late_evict_of_old_generation_keeps_the_new_connection() {
    let mock = h2_peer(Job::HoldSlowResetFresh).await;
    let (running, grpc, _config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "grpc_read_timeout 3s;",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    // /slow висит на соединении поколения 1 и упрётся в read_timeout позже.
    let slow_addr = running.addr;
    let slow_request = post("/slow", "ping");
    let slow = tokio::spawn(async move { ask(slow_addr, &slow_request).await });
    let deadline = Instant::now() + Duration::from_secs(5);
    while !seen(&mock).contains("POST /slow") {
        assert!(Instant::now() < deadline, "апстрим не получил /slow");
        sleep(Duration::from_millis(10)).await;
    }

    // /reset — ошибка потока на поколении 1; evict снимает только его.
    let reset = ask(running.addr, &post("/reset", "ping")).await;
    assert!(reset.contains("502") || reset.contains("504"), "{reset}");
    let after_reset = grpc.pool.snapshot();
    assert_eq!(after_reset.opens, 1, "{after_reset:?}");
    assert_eq!(after_reset.reuses, 1, "{after_reset:?}");
    assert_eq!(after_reset.evictions, 1, "{after_reset:?}");
    assert_eq!(after_reset.evicted_stale, 0, "{after_reset:?}");

    // Следующий запрос открывает поколение 2 и остаётся в пуле.
    let fresh = ask(running.addr, &post("/fast", "ping")).await;
    assert!(
        fresh.contains("200") && fresh.contains("fresh-body"),
        "{fresh}"
    );
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
    let after_fresh = grpc.pool.snapshot();
    assert_eq!(after_fresh.opens, 2, "{after_fresh:?}");
    assert_eq!(after_fresh.reuses, 1, "{after_fresh:?}");

    // /slow наконец падает по read_timeout и делает поздний evict поколения 1.
    let slow_response = slow.await.unwrap();
    assert!(slow_response.contains("504"), "{slow_response}");
    let stats = grpc.pool.snapshot();
    assert_eq!(
        stats.evictions, 1,
        "поздний evict не должен ничего вытеснять: {stats:?}"
    );
    assert_eq!(
        stats.evicted_stale, 1,
        "поздний evict должен считаться stale: {stats:?}"
    );
    assert_eq!(stats.opens, 2, "{stats:?}");

    // Поколение 2 не тронуто: следующий запрос переиспользует его без нового TCP.
    let again = ask(running.addr, &post("/fast", "ping")).await;
    assert!(
        again.contains("200") && again.contains("fresh-body"),
        "{again}"
    );
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "поздний evict удалил новое поколение"
    );
    let final_stats = grpc.pool.snapshot();
    assert_eq!(final_stats.opens, 2, "{final_stats:?}");
    assert_eq!(final_stats.reuses, 2, "{final_stats:?}");
    assert_eq!(final_stats.evictions, 1, "{final_stats:?}");
    assert_eq!(final_stats.evicted_stale, 1, "{final_stats:?}");
    running.stop().await;
    mock.stop().await;
}

async fn h2_call(addr: SocketAddr) -> (Vec<u8>, Option<String>) {
    let tcp = TcpStream::connect(addr).await.unwrap();
    let (mut client, connection) = timeout(Duration::from_secs(8), h2::client::handshake(tcp))
        .await
        .unwrap()
        .unwrap();
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let request = Request::builder()
        .method("POST")
        .uri("/demo.Svc/Call")
        .header("host", "t")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    send.send_data(Bytes::from_static(b"ping"), true).unwrap();
    let response = timeout(Duration::from_secs(8), response)
        .await
        .unwrap()
        .unwrap();
    let mut body = response.into_body();
    let mut data = Vec::new();
    while let Some(chunk) = body.data().await {
        let chunk = chunk.unwrap();
        data.extend_from_slice(&chunk);
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    let trailers = body.trailers().await.unwrap();
    let status = trailers.and_then(|map| {
        map.get("grpc-status")
            .and_then(|value| value.to_str().ok())
            .map(str::to_string)
    });
    (data, status)
}

#[tokio::test]
async fn accept_then_drop_is_bad_gateway_and_stall_is_timeout() {
    let dropped = accept_drop().await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", dropped.addr),
    ))
    .await;
    let reset = ask(
        running.addr,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(reset.contains("502"), "{reset}");
    running.stop().await;
    dropped.stop().await;

    let quiet = stall().await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", quiet.addr),
    ))
    .await;
    let connect = ask(
        running.addr,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(connect.contains("504"), "{connect}");
    running.stop().await;
    quiet.stop().await;

    let held = hold_headers().await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", held.addr),
    ))
    .await;
    let read = ask(
        running.addr,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(read.contains("504"), "{read}");
    running.stop().await;
    held.stop().await;
}

#[tokio::test]
async fn first_reset_falls_through_and_a_started_response_does_not() {
    let dropped = accept_drop().await;
    let live = h2_peer(Job::Reply(Bytes::from_static(b"from-second"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        &format!(
            "upstream u {{ server {}; server {}; }}",
            dropped.addr, live.addr
        ),
        "grpc_pass grpc://u;",
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert_eq!(response.matches("from-second").count(), 1, "{response}");
    assert_eq!(seen(&live).matches("POST").count(), 1, "{}", seen(&live));
    running.stop().await;
    dropped.stop().await;
    live.stop().await;

    let first = h2_peer(Job::ReadReset).await;
    let second = h2_peer(Job::Reply(Bytes::from_static(b"should-not"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        &format!(
            "upstream u {{ server {}; server {}; }}",
            first.addr, second.addr
        ),
        "grpc_pass grpc://u;",
    ))
    .await;
    let once = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(once.contains("502") || once.contains("504"), "{once}");
    assert!(!once.contains("should-not"), "{once}");
    assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
    assert!(!seen(&first).is_empty(), "первое тело не ушло");
    running.stop().await;
    first.stop().await;
    second.stop().await;

    let again = h2_peer(Job::ReadReset).await;
    let later = h2_peer(Job::Reply(Bytes::from_static(b"retried-body"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        &format!(
            "upstream u {{ server {}; server {}; }}",
            again.addr, later.addr
        ),
        "grpc_next_upstream error timeout non_idempotent;\ngrpc_pass grpc://u;",
    ))
    .await;
    let retried = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert_eq!(retried.matches("retried-body").count(), 1, "{retried}");
    running.stop().await;
    again.stop().await;
    later.stop().await;

    let started = h2_peer(Job::HeadersThenReset(Bytes::from_static(b"alpha"))).await;
    let other = h2_peer(Job::Reply(Bytes::from_static(b"beta-only"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        &format!(
            "upstream u {{ server {}; server {}; }}\ngrpc_next_upstream error timeout non_idempotent;",
            started.addr, other.addr
        ),
        "grpc_pass grpc://u;",
    ))
    .await;
    let partial = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(!partial.contains("beta-only"), "{partial}");
    assert_eq!(other.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    started.stop().await;
    other.stop().await;
}

#[tokio::test]
async fn oversized_content_length_does_not_connect() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"nope"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "client_max_body_size 4;",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("413"), "{response}");
    assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpcs_trusts_the_configured_ca_and_rejects_another() {
    let dir = tempfile::tempdir().unwrap();
    let (ca_pem, cert_pem, key_pem) = issued("localhost");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let (good, good_accepts) = tls_peer(cert_pem, key_pem, b"tls-body").await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2 TLSv1.3;\ngrpc_ssl_verify on;",
            good,
            slash(&ca_path)
        ),
    ))
    .await;
    let ok = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(ok.contains("tls-body"), "{ok}");
    assert_eq!(ok.matches("tls-body").count(), 1, "{ok}");
    let again = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(again.contains("tls-body"), "{again}");
    assert_eq!(
        good_accepts.load(Ordering::SeqCst),
        1,
        "последовательные grpcs-вызовы должны переиспользовать TLS-соединение"
    );
    running.stop().await;

    let (_other_ca, bad_cert, bad_key) = issued("localhost");
    let (bad, _) = tls_peer(bad_cert, bad_key, b"other-body").await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2;",
            bad,
            slash(&ca_path)
        ),
    ))
    .await;
    let rejected = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        rejected.contains("502") || rejected.contains("504"),
        "{rejected}"
    );
    assert!(!rejected.contains("other-body"), "{rejected}");
    running.stop().await;
}

fn slash(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn issued(name: &str) -> (String, String, String) {
    let mut ca_params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    (ca_cert.pem(), cert.pem(), key.serialize_pem())
}

struct IssuedBundle {
    ca_pem: String,
    server_cert: String,
    server_key: String,
    client_cert: String,
    client_key: String,
    /// CRL, отзывающая `SERVER_SERIAL` (сертификат сервера).
    crl_pem: String,
}

fn issued_bundle() -> IssuedBundle {
    const SERVER_SERIAL: u64 = 4242;
    let mut ca_params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);

    let server_key = rcgen::KeyPair::generate().unwrap();
    let mut server_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    server_params.serial_number = Some(rcgen::SerialNumber::from(SERVER_SERIAL));
    server_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    server_params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    let server_cert = server_params.signed_by(&server_key, &issuer).unwrap();

    let client_key = rcgen::KeyPair::generate().unwrap();
    let mut client_params =
        rcgen::CertificateParams::new(vec!["client.example".to_string()]).unwrap();
    client_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    client_params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    let client_cert = client_params.signed_by(&client_key, &issuer).unwrap();

    let now = time::OffsetDateTime::now_utc();
    let crl = rcgen::CertificateRevocationListParams {
        this_update: now - time::Duration::hours(1),
        next_update: now + time::Duration::days(30),
        crl_number: rcgen::SerialNumber::from(1u64),
        issuing_distribution_point: None,
        revoked_certs: vec![rcgen::RevokedCertParams {
            serial_number: rcgen::SerialNumber::from(SERVER_SERIAL),
            revocation_time: now - time::Duration::hours(1),
            reason_code: Some(rcgen::RevocationReason::KeyCompromise),
            invalidity_date: None,
        }],
        key_identifier_method: rcgen::KeyIdMethod::Sha256,
    }
    .signed_by(&issuer)
    .unwrap();

    IssuedBundle {
        ca_pem: ca_cert.pem(),
        server_cert: server_cert.pem(),
        server_key: server_key.serialize_pem(),
        client_cert: client_cert.pem(),
        client_key: client_key.serialize_pem(),
        crl_pem: crl.pem().unwrap(),
    }
}

async fn tls_peer(
    cert_pem: String,
    key_pem: String,
    payload: &'static [u8],
) -> (SocketAddr, Arc<AtomicU32>) {
    tls_peer_with_config(server_config(&cert_pem, &key_pem), payload).await
}

async fn tls_peer_with_config(
    config: Arc<rustls::ServerConfig>,
    payload: &'static [u8],
) -> (SocketAddr, Arc<AtomicU32>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicU32::new(0));
    let opened = Arc::clone(&accepts);
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let payload = Bytes::from_static(payload);
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            opened.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let payload = payload.clone();
            tokio::spawn(async move {
                let Ok(stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut connection = match h2::server::handshake(stream).await {
                    Ok(conn) => conn,
                    Err(_) => return,
                };
                while let Some(next) = connection.accept().await {
                    let Ok((request, mut respond)) = next else {
                        continue;
                    };
                    let (_parts, mut body) = request.into_parts();
                    while let Some(chunk) = body.data().await {
                        let Ok(chunk) = chunk else { break };
                        let _ = body.flow_control().release_capacity(chunk.len());
                    }
                    let response = Response::builder().status(200).body(()).unwrap();
                    let Ok(mut send) = respond.send_response(response, false) else {
                        return;
                    };
                    let _ = send.send_data(payload.clone(), true);
                }
            });
        }
    });
    (addr, accepts)
}

fn server_config(cert_pem: &str, key_pem: &str) -> Arc<rustls::ServerConfig> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&TLS12, &TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

fn server_config_mtls(
    cert_pem: &str,
    key_pem: &str,
    client_ca_pem: &str,
) -> Arc<rustls::ServerConfig> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDer::pem_slice_iter(client_ca_pem.as_bytes()) {
        roots.add(cert.unwrap()).unwrap();
    }
    let provider = crate::tls::ring_provider();
    let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
        Arc::new(roots),
        Arc::clone(&provider),
    )
    .build()
    .unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&TLS12, &TLS13])
        .unwrap()
        .with_client_cert_verifier(verifier)
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Arc::new(config)
}

fn load_text(text: &str) -> Result<crate::config::Config, crate::config::ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path)
}

fn skeleton(location: &str) -> String {
    format!(
        "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {location} }} }} }}\n"
    )
}

#[test]
fn parses_defaults_and_rejects_the_rest() {
    let config = load_text(&skeleton("grpc_pass grpc://127.0.0.1:9;")).unwrap();
    let grpc = config.sites[0].locations[0].grpc.clone().unwrap();
    assert!(config.sites[0].locations[0].proxy.is_none());
    assert!(config.sites[0].locations[0].files.is_none());
    assert_eq!(grpc.connect_timeout, Duration::from_secs(60));
    assert_eq!(grpc.read_timeout, Duration::from_secs(60));
    assert_eq!(grpc.send_timeout, Duration::from_secs(60));
    assert!(grpc.next_error && grpc.next_timeout);
    assert!(!grpc.next_non_idempotent);
    assert!(grpc.tls.is_none());
    assert!(!grpc.intercept_errors);
    assert_eq!(grpc.ignore_headers, 0);
    assert!(grpc.bind.is_none());
    assert!(!grpc.socket_keepalive);
    assert_eq!(
        grpc.hide,
        crate::grpc::DEFAULT_HIDE_HEADERS
            .iter()
            .map(|field| (*field).to_string())
            .collect::<Vec<_>>(),
        "gRPC default hide list (no X-Pad, unlike proxy)"
    );
    let proxy = load_text(&skeleton("proxy_pass http://127.0.0.1:9;")).unwrap();
    assert!(proxy.sites[0].locations[0].proxy.is_some());
    assert!(proxy.sites[0].locations[0].grpc.is_none());
    let named = load_text(
        "events { worker_connections 8; } http { upstream u { server 127.0.0.1:1; server 127.0.0.1:2; } server { listen 127.0.0.1:9; location / { grpc_pass grpc://u; } } }\n",
    )
    .unwrap();
    assert_eq!(
        named.sites[0].locations[0]
            .grpc
            .as_ref()
            .unwrap()
            .addrs
            .len(),
        2
    );
    let rejected = [
        ("grpc_pass grpc://$host;", "есть в nginx, у нас пока нет"),
        (
            "grpc_pass grpc://127.0.0.1:1; proxy_pass http://127.0.0.1:1;",
            "вместе",
        ),
        (
            "grpc_connect_timeout 0s; grpc_pass grpc://127.0.0.1:1;",
            "от 1 до 600",
        ),
        (
            "grpc_read_timeout 601s; grpc_pass grpc://127.0.0.1:1;",
            "от 1 до 600",
        ),
        (
            "grpc_next_upstream http_500; grpc_pass grpc://127.0.0.1:1;",
            "есть в nginx, у нас пока нет",
        ),
        (
            "grpc_ssl_protocols TLSv1; grpc_pass grpcs://127.0.0.1:1;",
            "TLS ниже 1.2 не принимается",
        ),
        (
            "grpc_ssl_protocols TLSv1.1; grpc_pass grpcs://127.0.0.1:1;",
            "TLS ниже 1.2 не принимается",
        ),
        (
            "grpc_ignore_headers X; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ignore_headers",
        ),
        (
            "grpc_ssl_ciphers DEFAULT; grpc_pass grpc://127.0.0.1:1;",
            "допустимы только точные TLS1.2-имена",
        ),
        (
            "grpc_ssl_password_file a; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_password_file",
        ),
        (
            "grpc_ssl_verify_depth 2; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_verify_depth",
        ),
        (
            "grpc_allow_upstream 127.0.0.1; grpc_pass grpc://127.0.0.1:1;",
            "есть в nginx, у нас пока нет",
        ),
        (
            "grpc_bind_dynamic on; grpc_pass grpc://127.0.0.1:1;",
            "есть в nginx, у нас пока нет",
        ),
        (
            "grpc_request_dynamic on; grpc_pass grpc://127.0.0.1:1;",
            "есть в nginx, у нас пока нет",
        ),
        (
            "grpc_ssl_key_log a; grpc_pass grpc://127.0.0.1:1;",
            "есть в nginx, у нас пока нет",
        ),
        (
            "grpc_pass grpcs://127.0.0.1:1;",
            "grpc_ssl_trusted_certificate",
        ),
        (
            "grpc_bind $remote_addr; grpc_pass grpc://127.0.0.1:1;",
            "grpc_bind",
        ),
        (
            "grpc_bind 127.0.0.1 transparent; grpc_pass grpc://127.0.0.1:1;",
            "grpc_bind",
        ),
        (
            "grpc_bind not-an-ip; grpc_pass grpc://127.0.0.1:1;",
            "grpc_bind",
        ),
        (
            "grpc_ssl_verify off; grpc_ssl_trusted_certificate any.pem; grpc_pass grpcs://127.0.0.1:1;",
            "grpc_ssl_verify off",
        ),
        (
            "grpc_ssl_verify off; grpc_ssl_crl any.crl; grpc_pass grpcs://127.0.0.1:1;",
            "grpc_ssl_crl",
        ),
        (
            "grpc_ssl_certificate cert.pem; grpc_pass grpcs://127.0.0.1:1;",
            "grpc_ssl_certificate_key",
        ),
        (
            "grpc_ssl_certificate_key key.pem; grpc_pass grpcs://127.0.0.1:1;",
            "grpc_ssl_certificate_key",
        ),
        (
            "grpc_ssl_name host:443; grpc_pass grpcs://127.0.0.1:1;",
            "grpc_ssl_name",
        ),
        (
            "grpc_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:UNKNOWN; grpc_pass grpc://127.0.0.1:1;",
            "UNKNOWN",
        ),
    ];
    for (location, needle) in rejected {
        let err = load_text(&skeleton(location)).unwrap_err().to_string();
        assert!(err.contains(needle), "{location} -> {err}");
    }
    let unknown = [
        "grpc_buffer_size 4k;",
        "grpc_socket_rcvbuf 4k;",
        "grpc_socket_sndbuf 4k;",
        "grpc_ssl_conf_command a b;",
    ];
    for location in unknown {
        let err = load_text(&skeleton(location)).unwrap_err().to_string();
        assert!(err.contains("неизвестная директива"), "{location} -> {err}");
    }
}

#[test]
fn strips_hop_by_hop_and_hidden_names() {
    let mut headers = HeaderMap::new();
    headers.insert("keep-alive", "timeout=5".parse().unwrap());
    headers.insert("connection", "close, x-hop".parse().unwrap());
    headers.insert("x-hop", "hidden".parse().unwrap());
    headers.insert("x-show", "visible".parse().unwrap());
    headers.insert("x-hide", "nope".parse().unwrap());
    headers.insert("grpc-status", "0".parse().unwrap());
    let out = strip(&headers, &["x-hide".to_string()]);
    let text = format!("{out:?}").to_ascii_lowercase();
    assert!(!text.contains("keep-alive"), "{text}");
    assert!(!text.contains("x-hop"), "{text}");
    assert!(text.contains("x-show"), "{text}");
    assert!(!text.contains("x-hide"), "{text}");
    assert!(text.contains("grpc-status"), "{text}");
}

#[tokio::test]
async fn phase_counters_record_connect_failure_and_retry() {
    let dropped = accept_drop().await;
    let live = h2_peer(Job::Reply(Bytes::from_static(b"after-connect-retry"))).await;
    let (running, grpc, _config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        &format!(
            "grpc_next_upstream error timeout non_idempotent;\nupstream u {{ server {}; server {}; }}",
            dropped.addr, live.addr
        ),
        "grpc_pass grpc://u;",
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert_eq!(
        response.matches("after-connect-retry").count(),
        1,
        "{response}"
    );
    let stats = grpc.pool_snapshot();
    assert_eq!(stats.attempts_total, 2, "{stats:?}");
    assert_eq!(stats.retries_total, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 1, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 2, "{stats:?}");
    assert_eq!(stats.responses_total, 1, "{stats:?}");
    assert_eq!(stats.headers_count, 1, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.opens, 1, "{stats:?}");
    running.stop().await;
    dropped.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn phase_counters_record_connect_timeout_from_new_connection() {
    let quiet = stall().await;
    let (running, grpc, _config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 1s;",
        &format!("grpc_pass grpc://{};", quiet.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let stats = grpc.pool_snapshot();
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.opens, 0, "{stats:?}");
    running.stop().await;
    quiet.stop().await;
}

#[tokio::test]
async fn phase_counters_record_send_timeout_before_headers() {
    let held = hold_headers().await;
    let (running, grpc, config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "grpc_read_timeout 1s;",
        &format!("grpc_pass grpc://{};", held.addr),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let stats = grpc.pool_snapshot();
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
    assert_eq!(stats.send_timeouts, 1, "{stats:?}");
    assert_eq!(stats.send_failures, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
    // Те же поля приходят в JSON метрик через grpc_pools.
    let live = crate::extra::Live::new();
    let json: serde_json::Value =
        serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
    let pools = json["grpc_pools"].as_array().unwrap();
    assert_eq!(pools.len(), 1, "{json}");
    for (field, expected) in [
        ("attempts_total", stats.attempts_total),
        ("retries_total", stats.retries_total),
        ("send_timeouts", stats.send_timeouts),
        ("send_failures", stats.send_failures),
        ("responses_total", stats.responses_total),
        ("connect_count", stats.connect_count),
        ("headers_count", stats.headers_count),
    ] {
        assert_eq!(pools[0][field].as_u64(), Some(expected), "{field}: {json}");
    }
    running.stop().await;
    held.stop().await;
}

#[tokio::test]
async fn phase_counters_record_stream_error_as_send_failure() {
    let mock = h2_peer(Job::ReadReset).await;
    let (running, grpc, _config) = Running::boot_watched(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        response.contains("502") || response.contains("504"),
        "{response}"
    );
    let stats = grpc.pool_snapshot();
    assert_eq!(stats.attempts_total, 1, "{stats:?}");
    assert_eq!(stats.retries_total, 0, "{stats:?}");
    assert_eq!(stats.connect_count, 1, "{stats:?}");
    assert_eq!(stats.connect_failures, 0, "{stats:?}");
    assert_eq!(stats.send_failures, 1, "{stats:?}");
    assert_eq!(stats.send_timeouts, 0, "{stats:?}");
    assert_eq!(stats.responses_total, 0, "{stats:?}");
    assert_eq!(stats.headers_count, 0, "{stats:?}");
    assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
    running.stop().await;
    mock.stop().await;
}

fn grpc_from_conf(text: &str) -> Grpc {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = crate::config::load(&path).unwrap();
    config.sites[0].locations[0].grpc.clone().unwrap()
}

async fn ask_forward(
    grpc: Grpc,
    max_body: u64,
    request: &str,
) -> (String, Vec<crate::trace::SpanData>) {
    let (root, captured) = crate::trace::build_test_root("http.request", 1, None, true, 1_000, 64);
    ask_forward_with_root(grpc, max_body, request, root, captured).await
}

async fn ask_forward_with_root(
    grpc: Grpc,
    max_body: u64,
    request: &str,
    root: crate::trace::Span,
    captured: crate::trace::Capture,
) -> (String, Vec<crate::trace::SpanData>) {
    let root_ctx = root.context();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, peer) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(socket);
        let service = hyper::service::service_fn(move |request: Request<Incoming>| {
            let grpc = grpc.clone();
            let ctx = root_ctx.clone();
            async move {
                let response = crate::trace::in_context(ctx, async move {
                    crate::grpc::forward(
                        request,
                        &grpc,
                        Ctx {
                            peer,
                            max_body,
                            http2: false,
                        },
                    )
                    .await
                })
                .await;
                Ok::<_, std::convert::Infallible>(response)
            }
        });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    });
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    let buf = timeout(
        Duration::from_secs(20),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap_or_else(|_| Ok(Vec::new()))
    .unwrap_or_default();
    let response = String::from_utf8_lossy(&buf).into_owned();
    drop(socket);
    let _ = timeout(Duration::from_secs(5), server).await;
    root.finish();
    let mut spans = Vec::new();
    for batch in captured.lock().unwrap().iter() {
        spans.extend(batch.spans.iter().cloned());
    }
    spans.sort_by_key(|span| (span.start_unix_nanos, span.span_id));
    (response, spans)
}

fn named<'a>(spans: &'a [crate::trace::SpanData], name: &str) -> Vec<&'a crate::trace::SpanData> {
    spans.iter().filter(|span| span.name == name).collect()
}

fn attr_i64(span: &crate::trace::SpanData, key: &str) -> Option<i64> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| match attribute.value {
            crate::trace::AttributeValue::Int(value) => Some(value),
            _ => None,
        })
}

fn attr_bool(span: &crate::trace::SpanData, key: &str) -> Option<bool> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| match attribute.value {
            crate::trace::AttributeValue::Bool(value) => Some(value),
            _ => None,
        })
}

fn attr_str<'a>(span: &'a crate::trace::SpanData, key: &str) -> Option<&'a str> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| match &attribute.value {
            crate::trace::AttributeValue::Str(value) => Some(value.as_str()),
            _ => None,
        })
}

#[tokio::test]
async fn trace_grpc_attempt_and_phase_children() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        response.contains("200") && response.contains("pong-body"),
        "{response}"
    );
    let root = named(&spans, "http.request");
    assert_eq!(root.len(), 1, "{spans:?}");
    let root_id = root[0].span_id;
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.kind, crate::trace::SpanKind::Client);
    assert_eq!(attempt.parent_span_id, Some(root_id));
    assert_eq!(attr_i64(attempt, "attempt"), Some(1));
    assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(1));
    assert_eq!(attr_i64(attempt, "upstream.peer.index"), Some(0));
    assert_eq!(attr_bool(attempt, "reused_connection"), Some(false));
    assert_eq!(attr_i64(attempt, "pool_generation"), Some(1));
    assert_eq!(attempt.outcome, "complete");
    assert_eq!(attr_i64(attempt, "grpc.status"), Some(0));
    assert_eq!(attr_str(attempt, "error.kind"), None);
    assert_eq!(attr_bool(attempt, "error"), None);

    let connect = named(&spans, "grpc.connect");
    let send_headers = named(&spans, "grpc.send_headers");
    let response_headers = named(&spans, "grpc.response_headers");
    let response_body = named(&spans, "grpc.response_body");
    assert_eq!(connect.len(), 1, "{spans:?}");
    assert_eq!(send_headers.len(), 1, "{spans:?}");
    assert_eq!(response_headers.len(), 1, "{spans:?}");
    assert_eq!(response_body.len(), 1, "{spans:?}");
    assert!(named(&spans, "tls.handshake").is_empty(), "{spans:?}");
    for child in [
        connect[0],
        send_headers[0],
        response_headers[0],
        response_body[0],
    ] {
        assert_eq!(child.parent_span_id, Some(attempt.span_id));
    }
    assert_eq!(connect[0].outcome, "complete");
    assert_eq!(attr_bool(connect[0], "reused_connection"), Some(false));
    assert_eq!(send_headers[0].outcome, "complete");
    assert_eq!(response_headers[0].outcome, "complete");
    assert_eq!(response_body[0].outcome, "complete");
    assert_eq!(attr_i64(response_body[0], "grpc.status"), Some(0));
    assert!(attempt.start_unix_nanos <= connect[0].start_unix_nanos);
    assert!(connect[0].end_unix_nanos <= send_headers[0].start_unix_nanos);
    assert!(send_headers[0].end_unix_nanos <= response_headers[0].start_unix_nanos);
    assert!(response_headers[0].end_unix_nanos <= response_body[0].start_unix_nanos);
    assert!(response_body[0].end_unix_nanos <= attempt.end_unix_nanos);
    let mock_addr = mock.addr.to_string();
    for attribute in &attempt.attributes {
        if let crate::trace::AttributeValue::Str(value) = &attribute.value {
            assert!(!value.contains(&mock_addr), "{attribute:?}");
            assert!(!value.contains("pong-body"), "{attribute:?}");
            assert!(!value.contains("authorization"), "{attribute:?}");
        }
    }
    let trace_hex: String = attempt
        .trace_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let span_hex: String = attempt
        .span_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let expected_traceparent = format!(
        "traceparent: 00-{trace_hex}-{span_hex}-{:02x}",
        attempt.trace_flags
    );
    assert!(
        seen(&mock).contains(&expected_traceparent),
        "{}",
        seen(&mock)
    );
    mock.stop().await;
}

#[tokio::test]
async fn trace_grpc_injects_tracestate_and_baggage_only_when_recording() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    // Recording root с входящим состоянием: заголовки уходят апстриму.
    let state = crate::trace::RemoteState::new(
        Some("rojo=1, congo=2"),
        Some("userId=alice%20smith;prop=1"),
    );
    let (root, captured) =
        crate::trace::build_test_root_remote("http.request", 1, None, state, true, 1_000, 64);
    let context = root.context();
    assert_eq!(context.tracestate.as_deref(), Some("rojo=1,congo=2"));
    let (response, spans) = ask_forward_with_root(
        grpc,
        1_048_576,
        &post("/demo.Svc/Call", "ping"),
        root,
        captured,
    )
    .await;
    assert!(
        response.contains("200") && response.contains("pong-body"),
        "{response}"
    );
    let attempt = named(&spans, "upstream.grpc.attempt")[0];
    let trace_hex: String = attempt
        .trace_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let span_hex: String = attempt
        .span_id
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let seen_text = seen(&mock);
    assert!(
        seen_text.contains(&format!(
            "traceparent: 00-{trace_hex}-{span_hex}-{:02x}",
            attempt.trace_flags
        )),
        "{seen_text}"
    );
    assert!(
        seen_text.contains("tracestate: rojo=1,congo=2"),
        "{seen_text}"
    );
    assert!(
        seen_text.contains("baggage: userId=alice%20smith;prop=1"),
        "{seen_text}"
    );
    assert_eq!(seen_text.matches("tracestate:").count(), 1, "{seen_text}");
    assert_eq!(seen_text.matches("baggage:").count(), 1, "{seen_text}");
    mock.stop().await;

    // Нерегистрирующий root (tail=off, head не sampled) с тем же состоянием:
    // исходящие заголовки не получают ни traceparent, ни state.
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"pong-body"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let state = crate::trace::RemoteState::new(Some("rojo=1"), Some("userId=alice%20smith"));
    let (root, captured) = crate::trace::build_test_root_full(
        "http.request",
        1,
        None,
        state,
        false,
        0,
        64,
        crate::trace::TraceTail::Off,
    );
    assert!(!root.is_recording());
    let (response, spans) = ask_forward_with_root(
        grpc,
        1_048_576,
        &post("/demo.Svc/Call", "ping"),
        root,
        captured,
    )
    .await;
    assert!(
        response.contains("200") && response.contains("pong-body"),
        "{response}"
    );
    let seen_text = seen(&mock).to_ascii_lowercase();
    assert!(!seen_text.contains("traceparent:"), "{seen_text}");
    assert!(!seen_text.contains("tracestate:"), "{seen_text}");
    assert!(!seen_text.contains("baggage:"), "{seen_text}");
    assert!(
        named(&spans, "upstream.grpc.attempt").is_empty(),
        "{spans:?}"
    );
    mock.stop().await;
}

#[tokio::test]
async fn trace_grpc_reused_connection_has_no_connect_child() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"pooled-body"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let (first_response, first_spans) =
        ask_forward(grpc.clone(), 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert!(first_response.contains("200"), "{first_response}");
    let (second_response, second_spans) =
        ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert!(second_response.contains("200"), "{second_response}");

    let first = named(&first_spans, "upstream.grpc.attempt");
    assert_eq!(first.len(), 1);
    assert_eq!(attr_bool(first[0], "reused_connection"), Some(false));
    assert_eq!(attr_i64(first[0], "pool_generation"), Some(1));
    assert_eq!(named(&first_spans, "grpc.connect").len(), 1);
    let second = named(&second_spans, "upstream.grpc.attempt");
    assert_eq!(second.len(), 1);
    assert_eq!(attr_bool(second[0], "reused_connection"), Some(true));
    assert_eq!(attr_i64(second[0], "pool_generation"), Some(1));
    assert!(named(&second_spans, "grpc.connect").is_empty());
    assert_eq!(named(&second_spans, "grpc.send_headers").len(), 1);
    assert_eq!(named(&second_spans, "grpc.response_headers").len(), 1);
    assert_eq!(named(&second_spans, "grpc.response_body").len(), 1);
    assert_eq!(second[0].outcome, "complete");
    mock.stop().await;
}

#[tokio::test]
async fn trace_grpc_connect_timeout_and_reset() {
    let quiet = stall().await;
    let mut grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", quiet.addr),
    ));
    grpc.connect_timeout = Duration::from_millis(150);
    let (response, spans) = ask_forward(
        grpc,
        1_048_576,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "timeout");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_timeout"));
    assert_eq!(attr_bool(attempts[0], "error"), Some(true));
    let connect = named(&spans, "grpc.connect");
    assert_eq!(connect.len(), 1, "{spans:?}");
    assert_eq!(connect[0].outcome, "timeout");
    assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_timeout"));
    assert!(named(&spans, "grpc.send_headers").is_empty());
    assert!(named(&spans, "grpc.response_headers").is_empty());
    assert!(named(&spans, "grpc.response_body").is_empty());
    assert!(named(&spans, "grpc.reset").is_empty());
    quiet.stop().await;

    let dropped = accept_drop().await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", dropped.addr),
    ));
    let (response, spans) = ask_forward(
        grpc,
        1_048_576,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("502"), "{response}");
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_reset"));
    let connect = named(&spans, "grpc.connect");
    assert_eq!(connect.len(), 1, "{spans:?}");
    assert_eq!(connect[0].outcome, "error");
    assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_reset"));
    assert!(named(&spans, "grpc.reset").is_empty());
    dropped.stop().await;
}

#[tokio::test]
async fn trace_grpc_headers_timeout_and_reset() {
    let held = hold_headers().await;
    let mut grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", held.addr),
    ));
    grpc.read_timeout = Duration::from_millis(150);
    let (response, spans) = ask_forward(
        grpc,
        1_048_576,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "timeout");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("send_timeout"));
    let response_headers = named(&spans, "grpc.response_headers");
    assert_eq!(response_headers.len(), 1, "{spans:?}");
    assert_eq!(response_headers[0].outcome, "timeout");
    assert_eq!(
        attr_str(response_headers[0], "error.kind"),
        Some("send_timeout")
    );
    assert_eq!(named(&spans, "grpc.send_headers").len(), 1);
    assert_eq!(named(&spans, "grpc.send_headers")[0].outcome, "complete");
    assert!(named(&spans, "grpc.response_body").is_empty());
    assert!(named(&spans, "grpc.reset").is_empty());
    held.stop().await;

    let mock = h2_peer(Job::ReadReset).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        response.contains("502") || response.contains("504"),
        "{response}"
    );
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("reset"));
    let response_headers = named(&spans, "grpc.response_headers");
    assert_eq!(response_headers.len(), 1, "{spans:?}");
    assert_eq!(response_headers[0].outcome, "error");
    assert_eq!(attr_str(response_headers[0], "error.kind"), Some("reset"));
    let resets = named(&spans, "grpc.reset");
    assert_eq!(resets.len(), 1, "{spans:?}");
    assert_eq!(resets[0].parent_span_id, Some(attempts[0].span_id));
    assert_eq!(resets[0].outcome, "error");
    assert_eq!(attr_str(resets[0], "error.kind"), Some("reset"));
    assert_eq!(attr_str(resets[0], "phase"), Some("headers"));
    assert!(named(&spans, "grpc.response_body").is_empty());
    mock.stop().await;
}

#[tokio::test]
async fn trace_grpc_body_completion_reset_and_timeout() {
    let mock = h2_peer(Job::SlowAndReset).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let (response, spans) = ask_forward(grpc, 1_048_576, &post("/slow", "ping")).await;
    assert!(
        response.contains("part-one") && response.contains("part-two"),
        "{response}"
    );
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "complete");
    assert_eq!(attr_i64(attempts[0], "grpc.status"), Some(0));
    let bodies = named(&spans, "grpc.response_body");
    assert_eq!(bodies.len(), 1);
    assert_eq!(bodies[0].outcome, "complete");
    assert_eq!(attr_i64(bodies[0], "grpc.status"), Some(0));
    assert!(bodies[0].end_unix_nanos <= attempts[0].end_unix_nanos);
    assert!(attempts[0].duration_ms >= 250, "{:?}", attempts[0]);
    assert!(attempts[0].duration_ms >= bodies[0].duration_ms);
    mock.stop().await;

    let mock = h2_peer(Job::HeadersThenReset(Bytes::from_static(b"alpha"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let (_response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("reset"));
    let bodies = named(&spans, "grpc.response_body");
    assert_eq!(bodies.len(), 1, "{spans:?}");
    assert_eq!(bodies[0].outcome, "error");
    assert_eq!(attr_str(bodies[0], "error.kind"), Some("reset"));
    let resets = named(&spans, "grpc.reset");
    assert_eq!(resets.len(), 1, "{spans:?}");
    assert_eq!(resets[0].parent_span_id, Some(attempts[0].span_id));
    assert_eq!(attr_str(resets[0], "phase"), Some("body"));
    assert_eq!(attr_str(resets[0], "error.kind"), Some("reset"));
    assert_eq!(attr_i64(attempts[0], "grpc.status"), None);
    mock.stop().await;

    let mock = h2_peer(Job::SlowAndReset).await;
    let mut grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    grpc.read_timeout = Duration::from_millis(100);
    let (_response, spans) = ask_forward(grpc, 1_048_576, &post("/slow", "ping")).await;
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "timeout");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("read_timeout"));
    let bodies = named(&spans, "grpc.response_body");
    assert_eq!(bodies.len(), 1, "{spans:?}");
    assert_eq!(bodies[0].outcome, "timeout");
    assert_eq!(attr_str(bodies[0], "error.kind"), Some("read_timeout"));
    assert!(named(&spans, "grpc.reset").is_empty());
    mock.stop().await;
}

#[tokio::test]
async fn trace_grpc_retry_attempts_are_siblings_under_root() {
    let dropped = accept_drop().await;
    let live = h2_peer(Job::Reply(Bytes::from_static(b"after-connect-retry"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        &format!(
            "grpc_next_upstream error timeout non_idempotent;\nupstream u {{ server {}; server {}; }}",
            dropped.addr, live.addr
        ),
        "grpc_pass grpc://u;",
    ));
    let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert_eq!(
        response.matches("after-connect-retry").count(),
        1,
        "{response}"
    );
    let root = named(&spans, "http.request");
    assert_eq!(root.len(), 1);
    let root_id = root[0].span_id;
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 2, "{spans:?}");
    for attempt in &attempts {
        assert_eq!(attempt.parent_span_id, Some(root_id));
        assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(2));
    }
    assert_eq!(attr_i64(attempts[0], "attempt"), Some(1));
    assert_eq!(attr_i64(attempts[0], "upstream.peer.index"), Some(0));
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_reset"));
    assert_eq!(attr_i64(attempts[1], "attempt"), Some(2));
    assert_eq!(attr_i64(attempts[1], "upstream.peer.index"), Some(1));
    assert_eq!(attempts[1].outcome, "complete");
    assert_eq!(attr_i64(attempts[1], "pool_generation"), Some(1));
    let connects = named(&spans, "grpc.connect");
    assert_eq!(connects.len(), 2, "{spans:?}");
    assert_eq!(connects[0].parent_span_id, Some(attempts[0].span_id));
    assert_eq!(connects[0].outcome, "error");
    assert_eq!(attr_str(connects[0], "error.kind"), Some("connect_reset"));
    assert_eq!(connects[1].parent_span_id, Some(attempts[1].span_id));
    assert_eq!(connects[1].outcome, "complete");
    dropped.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn trace_grpc_limit_is_aborted_without_error_kind() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"nope"))).await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "client_max_body_size 4;",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let (response, spans) = ask_forward(
        grpc,
        4,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n12345678\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.contains("413"), "{response}");
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "aborted");
    assert_eq!(attr_str(attempts[0], "error.kind"), None);
    assert_eq!(attr_bool(attempts[0], "error"), None);
    let response_headers = named(&spans, "grpc.response_headers");
    assert_eq!(response_headers.len(), 1, "{spans:?}");
    assert_eq!(response_headers[0].outcome, "aborted");
    assert_eq!(attr_str(response_headers[0], "error.kind"), None);
    assert!(named(&spans, "grpc.response_body").is_empty());
    assert!(named(&spans, "grpc.reset").is_empty());
    mock.stop().await;
}

#[tokio::test]
async fn trace_grpc_tls_handshake_success_and_trust_error() {
    let dir = tempfile::tempdir().unwrap();
    let (ca_pem, cert_pem, key_pem) = issued("localhost");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let (good, good_accepts) = tls_peer(cert_pem, key_pem, b"tls-body").await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2 TLSv1.3;\ngrpc_ssl_verify on;",
            good,
            slash(&ca_path)
        ),
    ));
    let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        response.contains("200") && response.contains("tls-body"),
        "{response}"
    );
    assert_eq!(good_accepts.load(Ordering::SeqCst), 1);
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.outcome, "complete");
    assert_eq!(attr_bool(attempt, "reused_connection"), Some(false));
    assert_eq!(attr_i64(attempt, "pool_generation"), Some(1));
    let connects = named(&spans, "grpc.connect");
    assert_eq!(connects.len(), 1, "{spans:?}");
    let connect = connects[0];
    assert_eq!(connect.parent_span_id, Some(attempt.span_id));
    assert_eq!(connect.outcome, "complete");
    let handshakes = named(&spans, "tls.handshake");
    assert_eq!(handshakes.len(), 1, "{spans:?}");
    let handshake = handshakes[0];
    assert_eq!(handshake.kind, crate::trace::SpanKind::Client);
    assert_eq!(handshake.parent_span_id, Some(connect.span_id));
    assert_eq!(handshake.outcome, "complete");
    assert_eq!(attr_str(handshake, "network"), Some("tcp"));
    assert_eq!(attr_bool(handshake, "tls"), Some(true));
    assert_eq!(attr_bool(handshake, "server_name"), Some(true));
    assert_eq!(attr_bool(handshake, "mtls"), Some(false));
    let version = attr_str(handshake, "version").unwrap_or("");
    assert!(matches!(version, "TLSv1.2" | "TLSv1.3"), "{spans:?}");
    assert_eq!(attr_str(handshake, "alpn"), Some("h2"));
    assert_eq!(attr_str(handshake, "error.kind"), None);
    assert!(handshake.start_unix_nanos >= connect.start_unix_nanos);
    assert!(handshake.end_unix_nanos <= connect.end_unix_nanos);
    let good_text = good.to_string();
    for attribute in &handshake.attributes {
        if let crate::trace::AttributeValue::Str(value) = &attribute.value {
            assert!(!value.contains("localhost"), "{attribute:?}");
            assert!(!value.contains(&good_text), "{attribute:?}");
            assert!(!value.contains("CERTIFICATE"), "{attribute:?}");
        }
    }

    let (_other_ca, bad_cert, bad_key) = issued("localhost");
    let (bad, _) = tls_peer(bad_cert, bad_key, b"other-body").await;
    let grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2;\ngrpc_ssl_verify on;",
            bad,
            slash(&ca_path)
        ),
    ));
    let (response, spans) = ask_forward(grpc, 1_048_576, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        response.contains("502") || response.contains("504"),
        "{response}"
    );
    assert!(!response.contains("other-body"), "{response}");
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_reset"));
    let connect = named(&spans, "grpc.connect");
    assert_eq!(connect.len(), 1, "{spans:?}");
    assert_eq!(connect[0].outcome, "error");
    assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_reset"));
    let handshakes = named(&spans, "tls.handshake");
    assert_eq!(handshakes.len(), 1, "{spans:?}");
    let handshake = handshakes[0];
    assert_eq!(handshake.parent_span_id, Some(connect[0].span_id));
    assert_eq!(handshake.outcome, "error");
    assert_eq!(attr_str(handshake, "error.kind"), Some("tls"));
    assert_eq!(attr_bool(handshake, "error"), Some(true));
    assert_eq!(attr_str(handshake, "network"), Some("tcp"));
    assert_eq!(attr_bool(handshake, "tls"), Some(true));
    assert_eq!(attr_bool(handshake, "server_name"), Some(true));
    assert_eq!(attr_bool(handshake, "mtls"), Some(false));
    assert_eq!(attr_str(handshake, "version"), None);
    assert_eq!(attr_str(handshake, "alpn"), None);
}

#[tokio::test]
async fn trace_grpc_tls_handshake_timeout() {
    let dir = tempfile::tempdir().unwrap();
    let (ca_pem, _cert_pem, _key_pem) = issued("localhost");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let quiet = stall().await;
    let mut grpc = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_pass grpcs://{};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_server_name on;\ngrpc_ssl_name localhost;\ngrpc_ssl_protocols TLSv1.2 TLSv1.3;\ngrpc_ssl_verify on;",
            quiet.addr,
            slash(&ca_path)
        ),
    ));
    grpc.connect_timeout = Duration::from_millis(150);
    let (response, spans) = ask_forward(
        grpc,
        1_048_576,
        "POST /demo.Svc/Call HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("504"), "{response}");
    let attempts = named(&spans, "upstream.grpc.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "timeout");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect_timeout"));
    let connect = named(&spans, "grpc.connect");
    assert_eq!(connect.len(), 1, "{spans:?}");
    assert_eq!(connect[0].outcome, "timeout");
    assert_eq!(attr_str(connect[0], "error.kind"), Some("connect_timeout"));
    let handshakes = named(&spans, "tls.handshake");
    assert_eq!(handshakes.len(), 1, "{spans:?}");
    let handshake = handshakes[0];
    assert_eq!(handshake.parent_span_id, Some(connect[0].span_id));
    assert_eq!(handshake.outcome, "timeout");
    assert_eq!(attr_str(handshake, "error.kind"), Some("timeout"));
    assert_eq!(attr_bool(handshake, "error"), Some(true));
    assert_eq!(attr_str(handshake, "version"), None);
    assert_eq!(attr_str(handshake, "alpn"), None);
    quiet.stop().await;
}

#[test]
fn grpc_bind_keepalive_intercept_and_header_directives_inherit_and_override() {
    let config = load_text(
        "events { worker_connections 8; }\n\
         http {\n\
           grpc_bind 127.0.0.1:40123;\n\
           grpc_socket_keepalive on;\n\
           grpc_intercept_errors on;\n\
           grpc_ignore_headers X-Accel-Redirect X-Accel-Expires;\n\
           grpc_hide_header X-Http-Hide;\n\
           grpc_pass_header Server;\n\
           server {\n\
             listen 127.0.0.1:9;\n\
             location /inherit { grpc_pass grpc://127.0.0.1:1; }\n\
             location /override {\n\
               grpc_bind off;\n\
               grpc_socket_keepalive off;\n\
               grpc_intercept_errors off;\n\
               grpc_ignore_headers Vary;\n\
               grpc_ignore_headers Set-Cookie;\n\
               grpc_hide_header X-Local-Hide;\n\
               grpc_pass_header X-Local-Pass;\n\
               grpc_pass grpc://127.0.0.1:2;\n\
             }\n\
           }\n\
         }\n",
    )
    .unwrap();
    let locations = &config.sites[0].locations;
    let a = locations[0].grpc.as_ref().unwrap();
    assert_eq!(
        a.bind,
        Some(crate::proxy::ProxyBind {
            ip: "127.0.0.1".parse().unwrap(),
            port: 40123,
        })
    );
    assert!(a.socket_keepalive);
    assert!(a.intercept_errors);
    assert_eq!(
        a.ignore_headers,
        crate::proxy::ignore_header_bit("X-Accel-Redirect").unwrap()
            | crate::proxy::ignore_header_bit("X-Accel-Expires").unwrap()
    );
    assert!(a.hide.contains(&"x-http-hide".to_string()), "{:?}", a.hide);
    assert!(a.hide.contains(&"date".to_string()), "{:?}", a.hide);
    assert!(
        !a.hide.iter().any(|field| field == "server"),
        "pass_header removes default hidden name: {:?}",
        a.hide
    );

    let b = locations[1].grpc.as_ref().unwrap();
    assert!(b.bind.is_none(), "grpc_bind off cancels inherited bind");
    assert!(!b.socket_keepalive);
    assert!(!b.intercept_errors);
    assert_eq!(
        b.ignore_headers,
        crate::proxy::ignore_header_bit("Vary").unwrap()
            | crate::proxy::ignore_header_bit("Set-Cookie").unwrap(),
        "first local grpc_ignore_headers replaces inherited mask, repeats OR"
    );
    assert!(b.hide.contains(&"x-local-hide".to_string()), "{:?}", b.hide);
    assert!(
        !b.hide.iter().any(|field| field == "x-http-hide"),
        "local hide list replaces inherited hide list: {:?}",
        b.hide
    );
    assert!(
        b.hide.iter().any(|field| field == "server"),
        "local pass list replaces inherited pass list: {:?}",
        b.hide
    );
    assert!(!b.hide.iter().any(|field| field == "x-local-pass"));
}

#[test]
fn grpc_ssl_directives_inherit_override_and_parse_supported_forms() {
    let dir = tempfile::tempdir().unwrap();
    let (ca_pem, _cert, _key) = issued("localhost");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let text = format!(
        "events {{ worker_connections 8; }} http {{ \
         grpc_ssl_server_name on; grpc_ssl_name http.test; grpc_ssl_session_reuse off; \
         grpc_ssl_protocols TLSv1.2; grpc_ssl_trusted_certificate \"{ca}\"; \
         grpc_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; \
         server {{ listen 127.0.0.1:9; \
           location /inherit {{ grpc_pass grpcs://127.0.0.1:1; }} \
           location /override {{ grpc_ssl_server_name off; grpc_ssl_name $arg_name; \
             grpc_ssl_session_reuse on; grpc_ssl_protocols TLSv1.3; grpc_ssl_verify on; \
             grpc_pass grpcs://127.0.0.1:2; }} \
         }} }}",
        ca = slash(&ca_path)
    );
    let config = load_text(&text).unwrap();
    let a = config.sites[0].locations[0].grpc.as_ref().unwrap();
    let at = a.tls.as_ref().unwrap();
    assert!(at.config.enable_sni);
    assert_eq!(at.name.as_deref(), Some("http.test"));
    assert!(a.name_template.is_none());
    assert_eq!(at.config.alpn_protocols, vec![b"h2".to_vec()]);
    assert_eq!(at.config.crypto_provider().cipher_suites.len(), 4);
    assert!(
        at.config
            .crypto_provider()
            .cipher_suites
            .iter()
            .any(|suite| suite.suite()
                == rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
    );
    assert!(!at
        .config
        .crypto_provider()
        .cipher_suites
        .iter()
        .any(|suite| suite.suite() == rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));
    let resumption_off = format!("{:?}", at.config.resumption);

    let b = config.sites[0].locations[1].grpc.as_ref().unwrap();
    let bt = b.tls.as_ref().unwrap();
    assert!(!bt.config.enable_sni);
    assert!(
        bt.name.is_none(),
        "dynamic grpc_ssl_name is resolved per request"
    );
    assert!(b.name_template.is_some());
    assert_ne!(
        resumption_off,
        format!("{:?}", bt.config.resumption),
        "grpc_ssl_session_reuse on overrides inherited off"
    );
}

#[test]
fn grpc_new_directives_reject_duplicates_and_unsupported_forms() {
    let cases: &[(&str, &str)] = &[
        (
            "grpc_intercept_errors on; grpc_intercept_errors off; grpc_pass grpc://127.0.0.1:1;",
            "grpc_intercept_errors",
        ),
        (
            "grpc_socket_keepalive on; grpc_socket_keepalive off; grpc_pass grpc://127.0.0.1:1;",
            "grpc_socket_keepalive",
        ),
        (
            "grpc_bind 127.0.0.1; grpc_bind off; grpc_pass grpc://127.0.0.1:1;",
            "grpc_bind",
        ),
        (
            "grpc_bind off extra; grpc_pass grpc://127.0.0.1:1;",
            "grpc_bind",
        ),
        (
            "grpc_ignore_headers; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ignore_headers",
        ),
        (
            "grpc_ssl_verify on; grpc_ssl_verify on; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_verify",
        ),
        (
            "grpc_ssl_name a.test; grpc_ssl_name b.test; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_name",
        ),
        (
            "grpc_ssl_session_reuse off; grpc_ssl_session_reuse on; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_session_reuse",
        ),
        (
            "grpc_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; grpc_ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_ciphers",
        ),
        (
            "grpc_ssl_verify_depth 1; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_verify_depth",
        ),
        (
            "grpc_ssl_password_file pass.txt; grpc_pass grpc://127.0.0.1:1;",
            "grpc_ssl_password_file",
        ),
    ];
    for (location, needle) in cases {
        let err = load_text(&skeleton(location)).unwrap_err().to_string();
        assert!(err.contains(needle), "{location} -> {err}");
    }
    // A duplicate grpc_ssl_protocols is not an error in nginx: the bitmask is
    // OR-ed at one level.
    let config = load_text(&skeleton(
        "grpc_ssl_protocols TLSv1.2; grpc_ssl_protocols TLSv1.3; grpc_pass grpc://127.0.0.1:1;",
    ))
    .unwrap();
    let grpc = config.sites[0].locations[0].grpc.as_ref().unwrap();
    assert!(grpc.tls.is_none());
}

#[tokio::test]
async fn grpc_bind_sets_source_address_and_socket_keepalive() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"bound-body"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_bind 127.0.0.2;\ngrpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(response.contains("bound-body"), "{response}");
    let peers = mock
        .peers
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .clone();
    assert_eq!(peers.len(), 1, "{peers:?}");
    assert_eq!(
        peers[0].ip().to_string(),
        "127.0.0.2",
        "grpc_bind должен задать локальный адрес исходящего TCP"
    );
    running.stop().await;

    let keep = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_socket_keepalive on;\ngrpc_pass grpc://{};", mock.addr),
    ));
    let stream = super::transport::tcp_connect(&keep, mock.addr)
        .await
        .unwrap();
    assert!(
        socket2::SockRef::from(&stream).keepalive().unwrap(),
        "grpc_socket_keepalive on должен включать SO_KEEPALIVE"
    );
    drop(stream);
    let plain = grpc_from_conf(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_pass grpc://{};", mock.addr),
    ));
    let stream = super::transport::tcp_connect(&plain, mock.addr)
        .await
        .unwrap();
    assert!(
        !socket2::SockRef::from(&stream).keepalive().unwrap(),
        "по умолчанию SO_KEEPALIVE выключен"
    );
    drop(stream);
    mock.stop().await;
}

#[tokio::test]
async fn grpc_intercept_errors_replaces_only_matching_statuses_when_enabled() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("err.html"), b"custom-grpc-error-page").unwrap();
    let root = slash(dir.path());
    let mock = h2_peer(Job::CustomReply {
        status: 503,
        headers: vec![
            ("content-type".to_string(), "application/grpc".to_string()),
            ("x-orig".to_string(), "upstream-orig".to_string()),
        ],
        payload: Bytes::from_static(b"upstream-error-body"),
    })
    .await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_intercept_errors on;\nerror_page 503 /err.html;\nroot \"{root}\";\ngrpc_pass grpc://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(response.starts_with("HTTP/1.1 503"), "{response}");
    assert!(response.contains("custom-grpc-error-page"), "{response}");
    assert!(!response.contains("upstream-error-body"), "{response}");
    assert!(
        !response.to_ascii_lowercase().contains("x-orig"),
        "исходные заголовки gRPC-ответа должны быть отброшены: {response}"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_intercept_errors off;\nerror_page 503 /err.html;\nroot \"{root}\";\ngrpc_pass grpc://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(response.contains("upstream-error-body"), "{response}");
    assert!(!response.contains("custom-grpc-error-page"), "{response}");
    assert!(response.contains("upstream-orig"), "{response}");
    running.stop().await;

    // on, но error_page для этого статуса нет — upstream-ответ не меняется.
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_intercept_errors on;\ngrpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(response.contains("upstream-error-body"), "{response}");
    assert!(response.contains("upstream-orig"), "{response}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpc_hide_pass_and_default_hide_lists_apply_to_response_headers() {
    let headers = vec![
        ("content-type".to_string(), "application/grpc".to_string()),
        ("server".to_string(), "upstream-server-value".to_string()),
        (
            "date".to_string(),
            "Mon, 01 Jan 2024 00:00:00 GMT".to_string(),
        ),
        (
            "x-accel-buffering".to_string(),
            "upstream-buffering-value".to_string(),
        ),
        ("x-custom".to_string(), "custom-value-here".to_string()),
        ("x-hide".to_string(), "explicit-hidden-value".to_string()),
        ("x-show".to_string(), "visible-value-here".to_string()),
    ];
    let mock = h2_peer(Job::CustomReply {
        status: 200,
        headers,
        payload: Bytes::from_static(b"header-body"),
    })
    .await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!("grpc_hide_header X-Hide;\ngrpc_pass grpc://{};", mock.addr),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    let lower = response.to_ascii_lowercase();
    assert!(response.contains("header-body"), "{response}");
    assert!(response.contains("visible-value-here"), "{response}");
    assert!(response.contains("custom-value-here"), "{response}");
    assert!(!response.contains("explicit-hidden-value"), "{response}");
    assert!(!response.contains("upstream-server-value"), "{response}");
    assert!(!response.contains("x-accel-buffering"), "{lower}");
    assert!(
        !lower.contains("upstream-buffering-value"),
        "default hidden X-Accel-Buffering: {response}"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_pass_header Server;\n\
             grpc_pass_header X-Accel-Buffering;\n\
             grpc_pass_header X-Custom;\n\
             grpc_hide_header X-Custom;\n\
             grpc_hide_header X-Hide;\n\
             grpc_hide_header X-Show;\n\
             grpc_pass grpc://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    let lower = response.to_ascii_lowercase();
    assert!(response.contains("upstream-server-value"), "{response}");
    assert!(response.contains("upstream-buffering-value"), "{response}");
    assert!(
        response.contains("custom-value-here"),
        "grpc_pass_header сильнее grpc_hide_header, как в nginx: {response}"
    );
    assert!(!response.contains("visible-value-here"), "{response}");
    assert!(!lower.contains("x-hide:"), "{response}");
    assert!(!response.contains("explicit-hidden-value"), "{response}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpc_set_header_expands_request_variables() {
    let mock = h2_peer(Job::Reply(Bytes::from_static(b"vars-body"))).await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_set_header X-Test \"$arg_q|$http_x_custom|$remote_addr\";\ngrpc_pass grpc://{};",
            mock.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /demo.Svc/Call?q=hello HTTP/1.1\r\nHost: t\r\nX-Custom: from-header\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("vars-body"), "{response}");
    let seen = seen(&mock);
    assert!(
        seen.contains("x-test: hello|from-header|127.0.0.1"),
        "grpc_set_header должен раскрывать переменные: {seen}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn grpcs_client_certificate_authenticates_to_mtls_upstream() {
    let bundle = issued_bundle();
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let client_cert_path = dir.path().join("client.pem");
    let client_key_path = dir.path().join("client.key");
    std::fs::write(&ca_path, &bundle.ca_pem).unwrap();
    std::fs::write(&client_cert_path, &bundle.client_cert).unwrap();
    std::fs::write(&client_key_path, &bundle.client_key).unwrap();
    let server = server_config_mtls(&bundle.server_cert, &bundle.server_key, &bundle.ca_pem);
    let (addr, _) = tls_peer_with_config(server, b"mtls-body").await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{addr};\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_server_name on;\n\
             grpc_ssl_name localhost;\n\
             grpc_ssl_certificate \"{}\";\n\
             grpc_ssl_certificate_key \"{}\";",
            slash(&ca_path),
            slash(&client_cert_path),
            slash(&client_key_path)
        ),
    ))
    .await;
    let ok = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(ok.contains("mtls-body"), "{ok}");
    running.stop().await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{addr};\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_server_name on;\n\
             grpc_ssl_name localhost;",
            slash(&ca_path)
        ),
    ))
    .await;
    let rejected = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        rejected.contains("502") || rejected.contains("504"),
        "{rejected}"
    );
    assert!(!rejected.contains("mtls-body"), "{rejected}");
    running.stop().await;
}

#[tokio::test]
async fn grpcs_default_ssl_name_uses_the_host_from_grpc_pass() {
    let (ca_pem, cert_pem, key_pem) = issued("localhost");
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let (addr, _) = tls_peer(cert_pem, key_pem, b"default-name-body").await;
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://localhost:{};\ngrpc_ssl_trusted_certificate \"{}\";",
            addr.port(),
            slash(&ca_path)
        ),
    ))
    .await;
    let response = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        response.contains("default-name-body"),
        "по умолчанию grpc_ssl_name = хост из grpc_pass: {response}"
    );
    running.stop().await;
}

#[tokio::test]
async fn grpcs_verify_off_and_dynamic_ssl_name_work_without_leaking_verification() {
    let (ca_pem, cert_pem, key_pem) = issued("localhost");
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let (addr, _) = tls_peer(cert_pem, key_pem, b"verify-body").await;

    // grpc_ssl_verify off: без trusted-сертификата и без проверки имени.
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_pass grpcs://{addr};\ngrpc_ssl_verify off;\ngrpc_ssl_name localhost;\ngrpc_ssl_server_name on;"
        ),
    ))
    .await;
    let ok = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(ok.contains("verify-body"), "{ok}");
    running.stop().await;

    // Безопасный default остаётся on: grpcs без trusted-сертификата отвергается.
    let err = load_text(&skeleton(&format!(
        "grpc_pass grpcs://{addr};\ngrpc_ssl_name localhost;"
    )))
    .unwrap_err()
    .to_string();
    assert!(err.contains("grpc_ssl_trusted_certificate"), "{err}");

    // SNI off не отключает проверку имени: grpc_ssl_name всё ещё проверяется.
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "",
        &format!(
            "grpc_pass grpcs://{addr};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_verify on;\ngrpc_ssl_server_name off;\ngrpc_ssl_name localhost;",
            slash(&ca_path)
        ),
    ))
    .await;
    let no_sni = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(no_sni.contains("verify-body"), "{no_sni}");
    running.stop().await;

    // grpc_ssl_name с переменной раскрывается на каждый запрос.
    let dynamic = format!(
        "grpc_pass grpcs://{addr};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_verify on;\ngrpc_ssl_server_name on;\ngrpc_ssl_name $arg_sni;",
        slash(&ca_path)
    );
    let running = Running::boot(&conf("127.0.0.1:0", "", &dynamic)).await;
    let good = ask(running.addr, &post("/demo.Svc/Call?sni=localhost", "ping")).await;
    assert!(good.contains("verify-body"), "{good}");
    running.stop().await;

    let running = Running::boot(&conf("127.0.0.1:0", "", &dynamic)).await;
    let bad = ask(
        running.addr,
        &post("/demo.Svc/Call?sni=wrong.example", "ping"),
    )
    .await;
    assert!(bad.contains("502") || bad.contains("504"), "{bad}");
    assert!(!bad.contains("verify-body"), "{bad}");
    running.stop().await;
}

#[tokio::test]
async fn grpcs_dynamic_ssl_name_does_not_reuse_pooled_connection_for_other_name() {
    let (ca_pem, cert_pem, key_pem) = issued("localhost");
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let (addr, _) = tls_peer(cert_pem, key_pem, b"dynamic-name-body").await;
    let dynamic = format!(
        "grpc_pass grpcs://{addr};\ngrpc_ssl_trusted_certificate \"{}\";\ngrpc_ssl_verify on;\ngrpc_ssl_server_name on;\ngrpc_ssl_name $arg_sni;",
        slash(&ca_path)
    );
    let (running, grpc, _) = Running::boot_watched(&conf("127.0.0.1:0", "", &dynamic)).await;

    let good = ask(running.addr, &post("/demo.Svc/Call?sni=localhost", "ping")).await;
    assert!(good.contains("dynamic-name-body"), "{good}");
    assert_eq!(grpc.pool_snapshot().opens, 1, "{:?}", grpc.pool_snapshot());

    let bad = ask(
        running.addr,
        &post("/demo.Svc/Call?sni=wrong.example", "ping"),
    )
    .await;
    assert!(bad.contains("502") || bad.contains("504"), "{bad}");
    assert!(!bad.contains("dynamic-name-body"), "{bad}");
    let stats = grpc.pool_snapshot();
    assert_eq!(stats.opens, 1, "{stats:?}");
    assert_eq!(
        stats.reuses, 0,
        "connection of another TLS name was reused: {stats:?}"
    );
    assert_eq!(stats.connect_failures, 1, "{stats:?}");

    let again = ask(running.addr, &post("/demo.Svc/Call?sni=localhost", "ping")).await;
    assert!(again.contains("dynamic-name-body"), "{again}");
    let stats = grpc.pool_snapshot();
    assert_eq!(stats.opens, 1, "{stats:?}");
    assert_eq!(stats.reuses, 1, "{stats:?}");
    running.stop().await;
}

#[tokio::test]
async fn grpcs_crl_rejects_revoked_server_certificate() {
    let bundle = issued_bundle();
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let crl_path = dir.path().join("crl.pem");
    std::fs::write(&ca_path, &bundle.ca_pem).unwrap();
    std::fs::write(&crl_path, &bundle.crl_pem).unwrap();
    let (addr, _) = tls_peer(bundle.server_cert, bundle.server_key, b"crl-body").await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{addr};\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_server_name on;\n\
             grpc_ssl_name localhost;",
            slash(&ca_path)
        ),
    ))
    .await;
    let ok = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(ok.contains("crl-body"), "{ok}");
    running.stop().await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{addr};\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_crl \"{}\";\n\
             grpc_ssl_server_name on;\n\
             grpc_ssl_name localhost;",
            slash(&ca_path),
            slash(&crl_path)
        ),
    ))
    .await;
    let revoked = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(
        revoked.contains("502") || revoked.contains("504"),
        "{revoked}"
    );
    assert!(!revoked.contains("crl-body"), "{revoked}");
    running.stop().await;
}

#[tokio::test]
async fn grpcs_ciphers_are_enforced_and_session_reuse_is_configurable() {
    let (ca_pem, cert_pem, key_pem) = issued("localhost");
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &ca_pem).unwrap();
    let (addr, _) = tls_peer(cert_pem, key_pem, b"cipher-body").await;

    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{addr};\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_server_name on;\n\
             grpc_ssl_name localhost;\n\
             grpc_ssl_protocols TLSv1.2;\n\
             grpc_ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;",
            slash(&ca_path)
        ),
    ))
    .await;
    let ok = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(ok.contains("cipher-body"), "{ok}");
    running.stop().await;

    // ECDSA-сертификат несовместим с RSA-only allowlist — клиент обязан
    // отвергнуть handshake, а не проигнорировать grpc_ssl_ciphers.
    let running = Running::boot(&conf(
        "127.0.0.1:0",
        "grpc_connect_timeout 15s; grpc_read_timeout 15s; grpc_send_timeout 15s;",
        &format!(
            "grpc_pass grpcs://{addr};\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_server_name on;\n\
             grpc_ssl_name localhost;\n\
             grpc_ssl_protocols TLSv1.2;\n\
             grpc_ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;",
            slash(&ca_path)
        ),
    ))
    .await;
    let bad = ask(running.addr, &post("/demo.Svc/Call", "ping")).await;
    assert!(bad.contains("502") || bad.contains("504"), "{bad}");
    assert!(!bad.contains("cipher-body"), "{bad}");
    running.stop().await;

    let config_for = |reuse: &str| {
        load_text(&skeleton(&format!(
            "grpc_pass grpcs://127.0.0.1:1;\n\
             grpc_ssl_trusted_certificate \"{}\";\n\
             grpc_ssl_session_reuse {reuse};",
            slash(&ca_path)
        )))
        .unwrap()
    };
    let on = config_for("on");
    let off = config_for("off");
    let on_debug = format!(
        "{:?}",
        on.sites[0].locations[0]
            .grpc
            .as_ref()
            .unwrap()
            .tls
            .as_ref()
            .unwrap()
            .config
            .resumption
    );
    let off_debug = format!(
        "{:?}",
        off.sites[0].locations[0]
            .grpc
            .as_ref()
            .unwrap()
            .tls
            .as_ref()
            .unwrap()
            .config
            .resumption
    );
    assert_ne!(
        on_debug, off_debug,
        "grpc_ssl_session_reuse off disables resumption"
    );
}
