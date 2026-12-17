use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use super::fastcgi::{fcgi_record, FCGI_END, FCGI_STDIN, FCGI_STDOUT};
use super::scgi::build_scgi;
use super::uwsgi::build_uwsgi;
use super::{Endpoint, Kind, Param, Spec};
use crate::trace::{AttributeValue, SpanData, SpanKind};
use crate::vars::Template;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{timeout, Instant};
use tokio_util::sync::CancellationToken;

struct Door {
    addr: SocketAddr,
    hits: Arc<Mutex<Vec<String>>>,
    accepts: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Door {
    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn seen(door: &Door) -> String {
    door.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .join("\n---\n")
}

fn last_dump(door: &Door) -> String {
    seen(door)
        .rsplit("\n---\n")
        .next()
        .unwrap_or("")
        .to_string()
}

fn dump_value(dump: &str, name: &str) -> String {
    let prefix = format!("{name}=");
    dump.lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or("")
        .to_string()
}

struct Running {
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn boot(text: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        Self {
            addr,
            shutdown,
            task,
        }
    }

    async fn stop(self) {
        self.shutdown.cancel();
        self.task.await.unwrap();
    }
}

fn conf(extra: &str, location: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\nfastcgi_connect_timeout 2s;\nfastcgi_read_timeout 2s;\nfastcgi_send_timeout 2s;\nscgi_connect_timeout 2s;\nscgi_read_timeout 2s;\nscgi_send_timeout 2s;\nuwsgi_connect_timeout 2s;\nuwsgi_read_timeout 2s;\nuwsgi_send_timeout 2s;\nmemcached_connect_timeout 2s;\nmemcached_read_timeout 2s;\nmemcached_send_timeout 2s;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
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

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
}

fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                walk(&path, out);
            } else {
                out.push(path);
            }
        }
    }
    walk(dir, &mut out);
    out
}

async fn wait_temp_empty(dir: &std::path::Path, what: &str) {
    let started = Instant::now();
    while !files_under(dir).is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "не дождались: {what}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

fn load_err(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    match crate::config::load(&path) {
        Err(err) => err.to_string(),
        Ok(_) => String::new(),
    }
}

async fn accept_loop<F>(job: F) -> Door
where
    F: Fn(TcpStream) + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    accept_loop_on(listener, job).await
}

async fn accept_loop_on<F>(listener: TcpListener, job: F) -> Door
where
    F: Fn(TcpStream) + Send + Sync + 'static,
{
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicU32::new(0));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let opened = Arc::clone(&accepts);
    let job = Arc::new(job);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((socket, _)) = accepted else { break };
            opened.fetch_add(1, Ordering::SeqCst);
            let job = Arc::clone(&job);
            let stop = stop.clone();
            tokio::spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = async move { job.as_ref()(socket); } => {}
                }
            });
        }
    });
    Door {
        addr,
        hits,
        accepts,
        shutdown,
        task,
    }
}

/// FastCGI-заглушка: декодирует FCGI_PARAMS и отдаёт их построчно.
async fn params_door() -> Door {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let raw = read_some(&mut socket, Duration::from_millis(200)).await;
            let dump = fcgi_params(&raw)
                .into_iter()
                .map(|(name, value)| format!("{name}={value}"))
                .collect::<Vec<_>>()
                .join("\n");
            push_hit(&hits, dump);
            let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nok";
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    door.hits = hits;
    door
}

async fn stall_door() -> Door {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(Mutex::new(Vec::new()));
    let accepts = Arc::new(AtomicU32::new(0));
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
                    () = tokio::time::sleep(Duration::from_secs(30)) => {}
                }
                drop(socket);
            });
        }
    });
    Door {
        addr,
        hits,
        accepts,
        shutdown,
        task,
    }
}

fn push_hit(hits: &Arc<Mutex<Vec<String>>>, text: String) {
    hits.lock()
        .unwrap_or_else(|err| err.into_inner())
        .push(text);
}

async fn read_some(socket: &mut TcpStream, idle: Duration) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match timeout(idle, socket.read(&mut tmp)).await {
            Ok(Ok(0)) | Err(_) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&tmp[..n]),
            Ok(Err(_)) => break,
        }
    }
    buf
}

fn fcgi_stdout(text: &str) -> Vec<u8> {
    let mut out = fcgi_record(FCGI_STDOUT, text.as_bytes()).unwrap();
    out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
    out
}

const FCGI_PAGE: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\npool-ok";
const FCGI_FAILOVER: &str =
    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nfailover-ok";

/// Читает один FastCGI-запрос из постоянного соединения: все записи до
/// пустого FCGI_STDIN включительно. None — EOF/ошибка (сервер закрыл conn).
async fn read_fcgi_request<S>(socket: &mut S) -> Option<Vec<u8>>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut raw = Vec::new();
    loop {
        let mut header = [0u8; 8];
        socket.read_exact(&mut header).await.ok()?;
        let kind = header[1];
        let len = usize::from(u16::from_be_bytes([header[4], header[5]]));
        let pad = usize::from(header[6]);
        let mut rest = vec![0u8; len + pad];
        socket.read_exact(&mut rest).await.ok()?;
        raw.extend_from_slice(&header);
        raw.extend_from_slice(&rest);
        if kind == FCGI_STDIN && len == 0 {
            return Some(raw);
        }
    }
}

/// Собрать содержимое FCGI_STDIN-записей запроса.
fn fcgi_stdin(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= raw.len() {
        let kind = raw[pos + 1];
        let len = usize::from(u16::from_be_bytes([raw[pos + 4], raw[pos + 5]]));
        let pad = usize::from(raw[pos + 6]);
        let start = pos + 8;
        let Some(end) = start.checked_add(len).filter(|end| *end <= raw.len()) else {
            break;
        };
        if kind == FCGI_STDIN {
            out.extend_from_slice(&raw[start..end]);
        }
        pos = end + pad;
    }
    out
}

fn fcgi_param_value(raw: &[u8], name: &str) -> String {
    fcgi_params(raw)
        .into_iter()
        .find_map(|(key, value)| (key == name).then_some(value))
        .unwrap_or_default()
}

/// FastCGI-заглушка, которая держит TCP-соединение и обслуживает
/// последовательные запросы на нём (как настоящий keepalive-сервер).
struct Keeper {
    addr: SocketAddr,
    accepts: Arc<AtomicU32>,
    requests: Arc<AtomicU32>,
    hits: Arc<Mutex<Vec<Vec<u8>>>>,
    closed: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Keeper {
    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }

    fn raw(&self, index: usize) -> Vec<u8> {
        self.hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .get(index)
            .cloned()
            .unwrap_or_default()
    }
}

async fn keepalive_door<F, Fut>(reply: F) -> Keeper
where
    F: Fn(usize, Vec<u8>) -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Vec<u8>> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicU32::new(0));
    let requests = Arc::new(AtomicU32::new(0));
    let hits = Arc::new(Mutex::new(Vec::new()));
    let closed = Arc::new(AtomicU32::new(0));
    let shutdown = CancellationToken::new();
    let stop = shutdown.clone();
    let opened = Arc::clone(&accepts);
    let handled = Arc::clone(&requests);
    let seen_hits = Arc::clone(&hits);
    let ended = Arc::clone(&closed);
    let reply = Arc::new(reply);
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                () = stop.cancelled() => break,
                result = listener.accept() => result,
            };
            let Ok((mut socket, _)) = accepted else { break };
            opened.fetch_add(1, Ordering::SeqCst);
            let reply = Arc::clone(&reply);
            let stop = stop.clone();
            let handled = Arc::clone(&handled);
            let seen_hits = Arc::clone(&seen_hits);
            let ended = Arc::clone(&ended);
            tokio::spawn(async move {
                tokio::select! {
                    () = stop.cancelled() => {}
                    () = async move {
                        while let Some(raw) = read_fcgi_request(&mut socket).await {
                            let n = handled.fetch_add(1, Ordering::SeqCst) as usize;
                            seen_hits
                                .lock()
                                .unwrap_or_else(|err| err.into_inner())
                                .push(raw.clone());
                            let response = reply(n, raw).await;
                            if socket.write_all(&response).await.is_err() {
                                break;
                            }
                        }
                        ended.fetch_add(1, Ordering::SeqCst);
                    } => {}
                }
            });
        }
    });
    Keeper {
        addr,
        accepts,
        requests,
        hits,
        closed,
        shutdown,
        task,
    }
}

/// Конфиг с произвольным набором location (для тестов маршрутизации по
/// разным upstream-блокам).
fn conf_locations(extra: &str, locations: &str) -> String {
    format!(
        "events {{ worker_connections 64; }}\nhttp {{\nabsolute_redirect off;\nfastcgi_connect_timeout 2s;\nfastcgi_read_timeout 2s;\nfastcgi_send_timeout 2s;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{extra}\nserver {{\nlisten 127.0.0.1:0;\n{locations}\n}}\n}}\n"
    )
}

/// Одноразовый HTTP-сервер с приложением (для тестов отмены future):
/// обслуживает ровно одно клиентское соединение в возвращаемой задаче.
async fn one_app_server(app: super::App) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, _peer) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(socket);
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                async move {
                    let http_vars = crate::vars::HttpVars::default();
                    let mut req = crate::vars::Req::from_parts(
                        test_parts(),
                        hyper::HeaderMap::new(),
                        &http_vars,
                    );
                    let response = super::forward(
                        request,
                        &app,
                        &mut req,
                        1_048_576,
                        &crate::config::ClientBody::default(),
                    )
                    .await;
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
        let _ = hyper::server::conn::http1::Builder::new()
            .serve_connection(io, service)
            .await;
    });
    (addr, task)
}

/// App с FastCGI-пулом, собранный напрямую (в обход парсера), чтобы
/// проверить отмену future и состояние пула.
fn pooled_test_app(addr: SocketAddr, keepalive: u32) -> (super::App, Arc<crate::proxy::Group>) {
    let group = crate::proxy::Group::new(
        vec![crate::proxy::Peer {
            addr,
            weight: 1,
            max_fails: 0,
            fail_timeout: Duration::from_secs(30),
            backup: false,
            down: false,
            route: None,
            dynamic: None,
            unix: None,
        }],
        keepalive,
        Duration::from_secs(60),
        Duration::from_secs(60 * 60),
        1000,
        crate::proxy::Balance::RoundRobin,
        None,
    );
    let app = super::open(Spec {
        kind: Kind::Fastcgi,
        addrs: vec![Endpoint::Tcp(addr)],
        params: Vec::new(),
        hide: Vec::new(),
        key: None,
        index: None,
        split: None,
        root: None,
        connect_timeout: Duration::from_secs(2),
        read_timeout: Duration::from_secs(2),
        send_timeout: Duration::from_secs(2),
        next_error: false,
        next_timeout: false,
        next_non_idempotent: false,
        next_invalid_header: false,
        intercept_errors: false,
        next_upstream_timeout: Duration::ZERO,
        next_upstream_tries: 0,
        pass_request_headers: true,
        pass_request_body: true,
        keep_conn: true,
        buffering: true,
        modifier1: 0,
        modifier2: 0,
        gzip_flag: 0,
        bind: None,
        socket_keepalive: false,
        next_invalid_response: false,
        next_not_found: false,
        group: Some(Arc::clone(&group)),
    });
    (app, group)
}

/// Разобрать FCGI_PARAMS из записанного запроса в пары имя/значение.
fn fcgi_params(raw: &[u8]) -> Vec<(String, String)> {
    let mut pairs = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= raw.len() {
        let kind = raw[pos + 1];
        let length = usize::from(u16::from_be_bytes([raw[pos + 4], raw[pos + 5]]));
        let padding = usize::from(raw[pos + 6]);
        let start = pos + 8;
        let Some(end) = start.checked_add(length).filter(|end| *end <= raw.len()) else {
            break;
        };
        if kind == 4 {
            let mut at = start;
            while at < end {
                let Some((name_len, advance)) = fcgi_nv_len(raw, at, end) else {
                    break;
                };
                at += advance;
                let Some((value_len, advance)) = fcgi_nv_len(raw, at, end) else {
                    break;
                };
                at += advance;
                if at + name_len + value_len > end {
                    break;
                }
                let name = String::from_utf8_lossy(&raw[at..at + name_len]).into_owned();
                let value = String::from_utf8_lossy(&raw[at + name_len..at + name_len + value_len])
                    .into_owned();
                pairs.push((name, value));
                at += name_len + value_len;
            }
        }
        pos = end + padding;
    }
    pairs
}

fn fcgi_nv_len(raw: &[u8], at: usize, end: usize) -> Option<(usize, usize)> {
    let first = *raw.get(at)?;
    if first & 0x80 == 0 {
        return Some((usize::from(first), 1));
    }
    if at + 4 > end {
        return None;
    }
    let length = (usize::from(first & 0x7f) << 24)
        | (usize::from(raw[at + 1]) << 16)
        | (usize::from(raw[at + 2]) << 8)
        | usize::from(raw[at + 3]);
    Some((length, 4))
}

fn test_parts() -> crate::vars::Parts {
    crate::vars::Parts {
        uri: "/app".to_string(),
        args: String::new(),
        request_uri: "/app".to_string(),
        host: "t".to_string(),
        remote_addr: "127.0.0.1".to_string(),
        scheme: "http".to_string(),
        method: "GET".to_string(),
        server_name: "t".to_string(),
        content_length: "0".to_string(),
        ..crate::vars::Parts::default()
    }
}

fn test_app(kind: Kind, addrs: Vec<SocketAddr>) -> super::App {
    super::open(Spec {
        kind,
        addrs: addrs.into_iter().map(Endpoint::Tcp).collect(),
        params: Vec::new(),
        hide: Vec::new(),
        key: None,
        index: None,
        split: None,
        root: None,
        connect_timeout: Duration::from_secs(2),
        read_timeout: Duration::from_secs(2),
        send_timeout: Duration::from_secs(2),
        next_error: false,
        next_timeout: false,
        next_non_idempotent: false,
        next_invalid_header: false,
        intercept_errors: false,
        next_upstream_timeout: Duration::ZERO,
        next_upstream_tries: 0,
        pass_request_headers: true,
        pass_request_body: true,
        keep_conn: false,
        buffering: true,
        modifier1: 0,
        modifier2: 0,
        gzip_flag: 0,
        bind: None,
        socket_keepalive: false,
        next_invalid_response: false,
        next_not_found: false,
        group: None,
    })
}

async fn ask_forward(app: super::App, request: &str) -> (String, Vec<SpanData>) {
    ask_forward_parts(app, request, test_parts()).await
}

/// Прогоняет `apps::forward` внутри `trace::in_context` под локальным
/// HTTP root и возвращает ответ и все записанные спаны.
async fn ask_forward_parts(
    app: super::App,
    request: &str,
    parts: crate::vars::Parts,
) -> (String, Vec<SpanData>) {
    let (root, captured) = crate::trace::build_test_root("http.request", 1, None, true, 1_000, 64);
    let root_ctx = root.context();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let parts = Arc::new(parts);
    let server = tokio::spawn(async move {
        let (socket, _peer) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(socket);
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                let ctx = root_ctx.clone();
                let parts = Arc::clone(&parts);
                async move {
                    let response = crate::trace::in_context(ctx, async move {
                        let http_vars = crate::vars::HttpVars::default();
                        let mut req = crate::vars::Req::from_parts(
                            crate::vars::Parts {
                                uri: parts.uri.clone(),
                                args: parts.args.clone(),
                                request_uri: parts.request_uri.clone(),
                                host: parts.host.clone(),
                                remote_addr: parts.remote_addr.clone(),
                                scheme: parts.scheme.clone(),
                                method: parts.method.clone(),
                                server_name: parts.server_name.clone(),
                                content_length: parts.content_length.clone(),
                                ..crate::vars::Parts::default()
                            },
                            hyper::HeaderMap::new(),
                            &http_vars,
                        );
                        super::forward(
                            request,
                            &app,
                            &mut req,
                            1_048_576,
                            &crate::config::ClientBody::default(),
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
        Duration::from_secs(8),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap_or_else(|_| Ok(Vec::new()))
    .unwrap_or_default();
    let response = String::from_utf8_lossy(&buf).into_owned();
    let _ = server.await;
    root.finish();
    let mut spans = Vec::new();
    for batch in captured
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .iter()
    {
        spans.extend(batch.spans.iter().cloned());
    }
    spans.sort_by_key(|span| (span.start_unix_nanos, span.span_id));
    (response, spans)
}

fn named<'a>(spans: &'a [SpanData], name: &str) -> Vec<&'a SpanData> {
    spans.iter().filter(|span| span.name == name).collect()
}

fn attr_i64(span: &SpanData, key: &str) -> Option<i64> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| match &attribute.value {
            AttributeValue::Int(value) => Some(*value),
            _ => None,
        })
}

fn attr_bool(span: &SpanData, key: &str) -> Option<bool> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| match &attribute.value {
            AttributeValue::Bool(value) => Some(*value),
            _ => None,
        })
}

fn attr_str<'a>(span: &'a SpanData, key: &str) -> Option<&'a str> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .and_then(|attribute| match &attribute.value {
            AttributeValue::Str(value) => Some(value.as_str()),
            _ => None,
        })
}

fn assert_no_canary(spans: &[SpanData], canaries: &[&str]) {
    for span in spans {
        for attribute in &span.attributes {
            let rendered = format!("{:?}", attribute.value);
            for canary in canaries {
                assert!(
                    !rendered.contains(canary),
                    "секрет {canary:?} попал в атрибут {} спана {}: {rendered}",
                    attribute.key,
                    span.name
                );
            }
        }
    }
}

#[test]
fn scgi_netstring_puts_comma_after_the_counted_bytes() {
    let outgoing = build_scgi(&[("CONTENT_LENGTH".into(), "0".into())], b"").unwrap();
    let text = String::from_utf8(outgoing.prelude).unwrap();
    let (len, rest) = text.split_once(':').unwrap();
    let len: usize = len.parse().unwrap();
    assert_eq!(rest.len(), len + 1);
    assert!(rest.ends_with(','));
    assert!(rest.contains("CONTENT_LENGTH"));
}

#[test]
fn uwsgi_packet_is_modifier_zero_little_endian() {
    let outgoing = build_uwsgi(&[("A".into(), "B".into())], b"z", 0, 0).unwrap();
    assert_eq!(outgoing.prelude[0], 0);
    assert_eq!(outgoing.prelude[3], 0);
    let size = u16::from_le_bytes([outgoing.prelude[1], outgoing.prelude[2]]) as usize;
    assert_eq!(outgoing.prelude.len(), 4 + size);
    assert_eq!(&outgoing.body[..], b"z");
}

#[test]
fn uwsgi_packet_carries_configured_modifiers() {
    let outgoing = build_uwsgi(&[("REQUEST_METHOD".into(), "GET".into())], b"", 22, 17).unwrap();
    assert_eq!(outgoing.prelude[0], 22);
    assert_eq!(outgoing.prelude[3], 17);
    let size = u16::from_le_bytes([outgoing.prelude[1], outgoing.prelude[2]]) as usize;
    assert_eq!(outgoing.prelude.len(), 4 + size);
}

#[tokio::test]
async fn fastcgi_returns_one_stdout_body() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let raw = read_some(&mut socket, Duration::from_millis(200)).await;
            push_hit(&hits, String::from_utf8_lossy(&raw).into_owned());
            let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Show: yes\r\nX-Hide: nope\r\nContent-Length: 9\r\n\r\nfast-body";
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    door.hits = hits;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_param NOTE hello;\nfastcgi_param VIA $request_method;\nfastcgi_hide_header X-Hide;\nfastcgi_pass {};",
            door.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /app?x=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 4\r\n\r\nping",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    assert_eq!(response.matches("fast-body").count(), 1, "{response}");
    assert!(
        response.to_ascii_lowercase().contains("x-show"),
        "{response}"
    );
    assert!(
        !response.to_ascii_lowercase().contains("x-hide"),
        "{response}"
    );
    assert!(!response.contains("nope"), "{response}");
    let dump = seen(&door);
    assert!(dump.contains("REQUEST_METHOD"), "{dump}");
    assert!(dump.contains("SCRIPT_NAME"), "{dump}");
    assert!(dump.contains("SCRIPT_FILENAME"), "{dump}");
    assert!(dump.contains("QUERY_STRING"), "{dump}");
    assert!(dump.contains("CONTENT_LENGTH"), "{dump}");
    assert!(dump.contains("NOTE"), "{dump}");
    assert!(dump.contains("hello"), "{dump}");
    assert!(dump.contains("VIA"), "{dump}");
    assert!(dump.contains("GET"), "{dump}");
    assert!(dump.contains("ping"), "{dump}");
    running.stop().await;
    door.stop().await;
}

// ---------------------------------------------------------------------------
// APPS-01: SCGI/uWSGI parity with FCGI-02/03 (headers/body request controls).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scgi_uwsgi_pass_request_headers_forwards_filtered_headers_and_explicit_overrides() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = adapter_door(kind, |_record| adapter_http("200 OK", "ok")).await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "{pass} {};\n{family}_param HTTP_X_KEEP server-value;\n{family}_param HTTP_EXPLICIT explicit-value;\n{family}_param NOTE hello;",
                door.addr
            ),
        ))
        .await;
        let request = concat!(
            "POST /app?x=1 HTTP/1.1\r\n",
            "Host: t\r\n",
            "Connection: close, X-Hop\r\n",
            "Keep-Alive: timeout=5\r\n",
            "Proxy-Authorization: Basic cHJveHk=\r\n",
            "Proxy-Connection: keep-alive\r\n",
            "TE: trailers\r\n",
            "Trailer: X-Trailer\r\n",
            "Upgrade: websocket\r\n",
            "Authorization: Basic dXNlcjpwYXNz\r\n",
            "Cookie: first=1\r\n",
            "Cookie: second=2\r\n",
            "X-Forwarded-For: 203.0.113.7\r\n",
            "X-Keep: client-value\r\n",
            "X-Explicit: client-explicit\r\n",
            "X-Hop: nominated\r\n",
            "Content-Type: text/plain\r\n",
            "Content-Length: 4\r\n",
            "\r\n",
            "ping"
        );
        let response = ask(running.addr, request).await;
        assert!(response.contains("200"), "{family}: {response}");
        let dump = last_dump(&door);
        assert_eq!(
            dump_value(&dump, "REQUEST_METHOD"),
            "POST",
            "{family}: {dump}"
        );
        assert_eq!(
            dump_value(&dump, "REQUEST_URI"),
            "/app?x=1",
            "{family}: {dump}"
        );
        assert_eq!(
            dump_value(&dump, "HTTP_AUTHORIZATION"),
            "Basic dXNlcjpwYXNz",
            "{family}: {dump}"
        );
        assert_eq!(
            dump_value(&dump, "HTTP_COOKIE"),
            "first=1; second=2",
            "{family}: {dump}"
        );
        assert_eq!(
            dump_value(&dump, "HTTP_X_FORWARDED_FOR"),
            "203.0.113.7",
            "{family}: {dump}"
        );
        assert_eq!(dump_value(&dump, "HTTP_HOST"), "t", "{family}: {dump}");
        // Explicit <family>_param HTTP_* wins over the derived client value
        // and is emitted exactly once (merged_params skips the derived one).
        assert_eq!(
            dump_value(&dump, "HTTP_X_KEEP"),
            "server-value",
            "{family}: {dump}"
        );
        assert_eq!(
            param_lines(&dump, "HTTP_X_KEEP"),
            1,
            "{family}: duplicate header param: {dump}"
        );
        assert_eq!(
            dump_value(&dump, "HTTP_EXPLICIT"),
            "explicit-value",
            "{family}: {dump}"
        );
        // Content-Type/Length stay separate CGI parameters, never HTTP_*.
        assert_eq!(
            dump_value(&dump, "CONTENT_TYPE"),
            "text/plain",
            "{family}: {dump}"
        );
        assert_eq!(dump_value(&dump, "CONTENT_LENGTH"), "4", "{family}: {dump}");
        assert_eq!(dump_value(&dump, "NOTE"), "hello", "{family}: {dump}");
        assert_eq!(dump_value(&dump, "#BODY#"), "ping", "{family}: {dump}");
        if kind == Kind::Uwsgi {
            assert_eq!(dump_value(&dump, "#MOD1#"), "0", "{family}: {dump}");
            assert_eq!(dump_value(&dump, "#MOD2#"), "0", "{family}: {dump}");
        }
        for absent in [
            "HTTP_CONNECTION",
            "HTTP_KEEP_ALIVE",
            "HTTP_PROXY_AUTHORIZATION",
            "HTTP_PROXY_CONNECTION",
            "HTTP_TE",
            "HTTP_TRAILER",
            "HTTP_UPGRADE",
            "HTTP_X_HOP",
            "HTTP_CONTENT_TYPE",
            "HTTP_CONTENT_LENGTH",
        ] {
            assert!(
                !dump
                    .lines()
                    .any(|line| line.starts_with(&format!("{absent}="))),
                "{family}: {absent} must be stripped: {dump}"
            );
        }
        assert_eq!(
            door.accepts.load(Ordering::SeqCst),
            1,
            "{family}: one TCP accept for the single request"
        );
        assert_eq!(hit_count(&door), 1, "{family}");
        running.stop().await;
        door.stop().await;

        // pass_request_headers off: only an explicit HTTP_* param remains,
        // while CONTENT_TYPE/CONTENT_LENGTH stay separate CGI params.
        let door = adapter_door(kind, |_record| adapter_http("200 OK", "ok")).await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "{pass} {};\n{family}_pass_request_headers off;\n{family}_param HTTP_EXPLICIT kept;",
                door.addr
            ),
        ))
        .await;
        let request = concat!(
            "GET /app HTTP/1.1\r\n",
            "Host: t\r\n",
            "Authorization: Basic c2VjcmV0\r\n",
            "Cookie: session=cookie-canary\r\n",
            "X-Keep: client-value\r\n",
            "Content-Type: text/plain\r\n",
            "Connection: close\r\n",
            "\r\n",
        );
        let response = ask(running.addr, request).await;
        assert!(response.contains("200"), "{family}: {response}");
        let dump = last_dump(&door);
        let http_names: Vec<&str> = dump
            .lines()
            .filter(|line| line.starts_with("HTTP_"))
            .collect();
        assert_eq!(
            http_names,
            vec!["HTTP_EXPLICIT=kept"],
            "{family}: only an explicit HTTP_* param may remain: {dump}"
        );
        assert_eq!(
            dump_value(&dump, "CONTENT_TYPE"),
            "text/plain",
            "{family}: {dump}"
        );
        assert_eq!(dump_value(&dump, "CONTENT_LENGTH"), "0", "{family}: {dump}");
        assert!(
            !dump.contains("cookie-canary") && !dump.contains("Basic c2VjcmV0"),
            "{family}: request headers leaked into the app record: {dump}"
        );
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_pass_request_body_off_sends_empty_body_and_does_not_hang() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = adapter_door(kind, |_record| adapter_http("200 OK", "ok")).await;
        let running = Running::boot(&conf(
            "",
            &format!("{pass} {};\n{family}_pass_request_body off;", door.addr),
        ))
        .await;

        // Declared Content-Length POST: body is not forwarded and the CGI
        // CONTENT_LENGTH is synthesized from the actually sent (empty) body.
        let post = ask(
            running.addr,
            "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nhello=world",
        )
        .await;
        assert!(post.contains("200"), "{family}: {post}");
        let dump = last_dump(&door);
        assert_eq!(
            dump_value(&dump, "REQUEST_METHOD"),
            "POST",
            "{family}: {dump}"
        );
        assert_eq!(dump_value(&dump, "CONTENT_LENGTH"), "0", "{family}: {dump}");
        assert_eq!(
            dump_value(&dump, "CONTENT_TYPE"),
            "application/x-www-form-urlencoded",
            "{family}: {dump}"
        );
        assert_eq!(dump_value(&dump, "#BODY#"), "", "{family}: {dump}");

        // Chunked POST with body off: the response must not wait for the
        // client body, and the body must not be forwarded either.
        let chunked = timeout(
            Duration::from_secs(5),
            ask(
                running.addr,
                "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nchunk!\r\n0\r\n\r\n",
            ),
        )
        .await
        .unwrap_or_else(|_| panic!("{family}: body-off chunked request must not hang"));
        assert!(chunked.contains("200"), "{family}: {chunked}");
        let dump = last_dump(&door);
        assert_eq!(
            dump_value(&dump, "REQUEST_METHOD"),
            "POST",
            "{family}: {dump}"
        );
        assert_eq!(dump_value(&dump, "CONTENT_LENGTH"), "0", "{family}: {dump}");
        assert_eq!(dump_value(&dump, "#BODY#"), "", "{family}: {dump}");
        assert_eq!(door.accepts.load(Ordering::SeqCst), 2, "{family}");
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn uwsgi_modifier_directives_reach_the_wire_with_inheritance() {
    let door = adapter_door(Kind::Uwsgi, |_record| adapter_http("200 OK", "ok")).await;
    let running = Running::boot(&conf(
        "uwsgi_modifier1 22;\nuwsgi_modifier2 17;",
        &format!("uwsgi_pass {};", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "#MOD1#"), "22", "{dump}");
    assert_eq!(dump_value(&dump, "#MOD2#"), "17", "{dump}");
    running.stop().await;
    door.stop().await;

    // A location-level override affects only that location.
    let door = adapter_door(Kind::Uwsgi, |_record| adapter_http("200 OK", "ok")).await;
    let running = Running::boot(&conf_locations(
        "uwsgi_modifier1 1;\nuwsgi_modifier2 2;",
        &format!(
            "location /inherit {{ uwsgi_pass {}; }}\nlocation /override {{ uwsgi_modifier1 10; uwsgi_modifier2 20; uwsgi_pass {}; }}",
            door.addr, door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/inherit")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "#MOD1#"), "1", "{dump}");
    assert_eq!(dump_value(&dump, "#MOD2#"), "2", "{dump}");
    let response = ask(running.addr, &get("/override")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "#MOD1#"), "10", "{dump}");
    assert_eq!(dump_value(&dump, "#MOD2#"), "20", "{dump}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_index_and_split_path_info_build_params() {
    let door = params_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "root \"/srv/www\";\nfastcgi_index index.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;\nfastcgi_param MY_SCRIPT $fastcgi_script_name;\nfastcgi_param MY_PATH $fastcgi_path_info;\nfastcgi_pass {};",
            door.addr
        ),
    ))
    .await;

    let response = ask(running.addr, &get("/")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "SCRIPT_NAME"), "/index.php", "{dump}");
    assert_eq!(
        dump_value(&dump, "SCRIPT_FILENAME"),
        "/srv/www/index.php",
        "{dump}"
    );
    assert_eq!(dump_value(&dump, "PATH_INFO"), "", "{dump}");
    assert_eq!(dump_value(&dump, "QUERY_STRING"), "", "{dump}");
    assert_eq!(dump_value(&dump, "REQUEST_URI"), "/", "{dump}");
    assert_eq!(dump_value(&dump, "DOCUMENT_ROOT"), "/srv/www", "{dump}");
    assert_eq!(dump_value(&dump, "MY_SCRIPT"), "/index.php", "{dump}");
    assert_eq!(dump_value(&dump, "MY_PATH"), "", "{dump}");

    let response = ask(running.addr, &get("/app.php/extra?x=1")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "SCRIPT_NAME"), "/app.php", "{dump}");
    assert_eq!(
        dump_value(&dump, "SCRIPT_FILENAME"),
        "/srv/www/app.php",
        "{dump}"
    );
    assert_eq!(dump_value(&dump, "PATH_INFO"), "/extra", "{dump}");
    assert_eq!(dump_value(&dump, "QUERY_STRING"), "x=1", "{dump}");
    assert_eq!(
        dump_value(&dump, "REQUEST_URI"),
        "/app.php/extra?x=1",
        "{dump}"
    );
    assert_eq!(dump_value(&dump, "MY_SCRIPT"), "/app.php", "{dump}");
    assert_eq!(dump_value(&dump, "MY_PATH"), "/extra", "{dump}");

    // Нет совпадения: исходное имя скрипта и пустой PATH_INFO.
    let response = ask(running.addr, &get("/plain.txt?y=2")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "SCRIPT_NAME"), "/plain.txt", "{dump}");
    assert_eq!(dump_value(&dump, "PATH_INFO"), "", "{dump}");
    assert_eq!(dump_value(&dump, "QUERY_STRING"), "y=2", "{dump}");
    assert_eq!(dump_value(&dump, "MY_PATH"), "", "{dump}");

    let response = ask(running.addr, &get("/folder/")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    assert_eq!(
        dump_value(&dump, "SCRIPT_NAME"),
        "/folder/index.php",
        "{dump}"
    );
    assert_eq!(dump_value(&dump, "PATH_INFO"), "", "{dump}");
    running.stop().await;
    door.stop().await;
}

#[test]
fn fastcgi_index_and_split_validation_and_inheritance() {
    let ok = |extra: &str, location: &str| {
        let pass = "fastcgi_pass 127.0.0.1:9;";
        load_err(&conf(extra, &format!("{location}\n{pass}")))
    };
    let duplicate_index = ok("", "fastcgi_index a.php; fastcgi_index b.php;");
    assert!(
        duplicate_index.contains("fastcgi_index") && duplicate_index.contains("повтор"),
        "{duplicate_index}"
    );
    let empty_index = ok("", "fastcgi_index \"\";");
    assert!(empty_index.contains("fastcgi_index"), "{empty_index}");
    let slash_index = ok("", "fastcgi_index \"a/b.php\";");
    assert!(slash_index.contains("fastcgi_index"), "{slash_index}");
    let variable_index = ok("", "fastcgi_index $script;");
    assert!(variable_index.contains("fastcgi_index"), "{variable_index}");

    let duplicate_split = ok(
        "",
        "fastcgi_split_path_info ^(.+?\\.php)(/.*)$; fastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
    );
    assert!(
        duplicate_split.contains("fastcgi_split_path_info") && duplicate_split.contains("повтор"),
        "{duplicate_split}"
    );
    let bad_regex = ok("", "fastcgi_split_path_info \"(unclosed\";");
    assert!(bad_regex.contains("fastcgi_split_path_info"), "{bad_regex}");
    let one_capture = ok("", "fastcgi_split_path_info ^(.+?\\.php)$;");
    assert!(
        one_capture.contains("fastcgi_split_path_info") && one_capture.contains('2'),
        "{one_capture}"
    );
    let three_captures = ok("", "fastcgi_split_path_info ^(.+?\\.php)(/.*)$(.*)$;");
    assert!(
        three_captures.contains("fastcgi_split_path_info") && three_captures.contains('2'),
        "{three_captures}"
    );
    let wrong_family = ok("", "scgi_index index.php;");
    assert!(wrong_family.contains("scgi_index"), "{wrong_family}");

    assert!(
        ok("", "fastcgi_split_path_info ^(.+?\\.php)(/.*)$;").is_empty(),
        "{}",
        ok("", "fastcgi_split_path_info ^(.+?\\.php)(/.*)$;")
    );
    let inherited = ok(
        "fastcgi_index index.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
        "",
    );
    assert!(inherited.is_empty(), "{inherited}");
    let overridden = ok(
        "fastcgi_index index.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
        "fastcgi_index home.php;\nfastcgi_split_path_info ^(.+?\\.php)(/.*)$;",
    );
    assert!(overridden.is_empty(), "{overridden}");
    let server_level = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; fastcgi_index index.php; fastcgi_split_path_info ^(.+?\\.php)(/.*)$; location / { fastcgi_pass 127.0.0.1:9; } } }",
    );
    assert!(server_level.is_empty(), "{server_level}");
}

#[tokio::test]
async fn scgi_returns_one_http_body() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let raw = read_some(&mut socket, Duration::from_millis(200)).await;
            push_hit(&hits, String::from_utf8_lossy(&raw).into_owned());
            let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nscgi-body";
            let _ = socket.write_all(page).await;
        });
    })
    .await;
    door.hits = hits;
    let running = Running::boot(&conf("", &format!("scgi_pass {};", door.addr))).await;
    let response = ask(running.addr, &get("/deep")).await;
    assert!(response.contains("200"), "{response}");
    assert_eq!(response.matches("scgi-body").count(), 1, "{response}");
    let dump = seen(&door);
    assert!(dump.contains("CONTENT_LENGTH"), "{dump}");
    assert!(dump.contains("REQUEST_METHOD"), "{dump}");
    assert!(dump.contains("REQUEST_URI"), "{dump}");
    assert!(dump.contains("/deep"), "{dump}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn uwsgi_returns_one_http_body() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let raw = read_some(&mut socket, Duration::from_millis(200)).await;
            let modifier = raw.first().copied().unwrap_or(0xff);
            push_hit(
                &hits,
                format!("mod {modifier}\n{}", String::from_utf8_lossy(&raw)),
            );
            let page = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nuwsgi-body";
            let _ = socket.write_all(page).await;
        });
    })
    .await;
    door.hits = hits;
    let running = Running::boot(&conf("", &format!("uwsgi_pass {};", door.addr))).await;
    let response = ask(running.addr, &get("/run")).await;
    assert!(response.contains("200"), "{response}");
    assert_eq!(response.matches("uwsgi-body").count(), 1, "{response}");
    let dump = seen(&door);
    assert!(dump.contains("mod 0"), "{dump}");
    assert!(dump.contains("REQUEST_METHOD"), "{dump}");
    running.stop().await;
    door.stop().await;
}

// ---------------------------------------------------------------------------
// APPS-01: real SCGI / uWSGI wire adapters for the shared app policy tests.
// ---------------------------------------------------------------------------

#[derive(Debug)]
struct AdapterRecord {
    params: Vec<(String, String)>,
    body: Vec<u8>,
    modifier1: u8,
    modifier2: u8,
}

impl AdapterRecord {
    fn param(&self, name: &str) -> String {
        self.params
            .iter()
            .find_map(|(key, value)| (key == name).then_some(value.clone()))
            .unwrap_or_default()
    }

    fn dump(&self) -> String {
        let mut text = self
            .params
            .iter()
            .map(|(name, value)| format!("{name}={value}"))
            .collect::<Vec<_>>()
            .join("\n");
        text.push_str(&format!(
            "\n#BODY#={}\n#MOD1#={}\n#MOD2#={}",
            String::from_utf8_lossy(&self.body),
            self.modifier1,
            self.modifier2
        ));
        text
    }
}

fn parse_scgi_payload(payload: &[u8]) -> Option<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        let end = payload[pos..].iter().position(|byte| *byte == 0)? + pos;
        let name = String::from_utf8_lossy(&payload[pos..end]).into_owned();
        pos = end + 1;
        let end = payload[pos..].iter().position(|byte| *byte == 0)? + pos;
        let value = String::from_utf8_lossy(&payload[pos..end]).into_owned();
        pos = end + 1;
        pairs.push((name, value));
    }
    Some(pairs)
}

fn parse_uwsgi_payload(payload: &[u8]) -> Option<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    let mut pos = 0usize;
    while pos < payload.len() {
        if pos + 2 > payload.len() {
            return None;
        }
        let key_len = usize::from(u16::from_le_bytes([payload[pos], payload[pos + 1]]));
        pos += 2;
        if pos + key_len > payload.len() {
            return None;
        }
        let name = String::from_utf8_lossy(&payload[pos..pos + key_len]).into_owned();
        pos += key_len;
        if pos + 2 > payload.len() {
            return None;
        }
        let val_len = usize::from(u16::from_le_bytes([payload[pos], payload[pos + 1]]));
        pos += 2;
        if pos + val_len > payload.len() {
            return None;
        }
        let value = String::from_utf8_lossy(&payload[pos..pos + val_len]).into_owned();
        pos += val_len;
        pairs.push((name, value));
    }
    Some(pairs)
}

async fn read_scgi_request(socket: &mut TcpStream) -> Option<AdapterRecord> {
    let mut digits = Vec::new();
    loop {
        let mut byte = [0u8; 1];
        socket.read_exact(&mut byte).await.ok()?;
        if byte[0] == b':' {
            break;
        }
        if !byte[0].is_ascii_digit() || digits.len() >= 10 {
            return None;
        }
        digits.push(byte[0]);
    }
    let len = std::str::from_utf8(&digits).ok()?.parse::<usize>().ok()?;
    if len > 16 * 1024 * 1024 {
        return None;
    }
    let mut payload = vec![0u8; len];
    socket.read_exact(&mut payload).await.ok()?;
    let mut comma = [0u8; 1];
    socket.read_exact(&mut comma).await.ok()?;
    if comma[0] != b',' {
        return None;
    }
    let params = parse_scgi_payload(&payload)?;
    let content_length = params
        .iter()
        .find_map(|(name, value)| {
            (name == "CONTENT_LENGTH")
                .then(|| value.parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        socket.read_exact(&mut body).await.ok()?;
    }
    Some(AdapterRecord {
        params,
        body,
        modifier1: 0,
        modifier2: 0,
    })
}

async fn read_uwsgi_request(socket: &mut TcpStream) -> Option<AdapterRecord> {
    let mut header = [0u8; 4];
    socket.read_exact(&mut header).await.ok()?;
    let modifier1 = header[0];
    let len = usize::from(u16::from_le_bytes([header[1], header[2]]));
    let modifier2 = header[3];
    let mut payload = vec![0u8; len];
    socket.read_exact(&mut payload).await.ok()?;
    let params = parse_uwsgi_payload(&payload)?;
    let content_length = params
        .iter()
        .find_map(|(name, value)| {
            (name == "CONTENT_LENGTH")
                .then(|| value.parse::<usize>().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; content_length];
    if content_length > 0 {
        socket.read_exact(&mut body).await.ok()?;
    }
    Some(AdapterRecord {
        params,
        body,
        modifier1,
        modifier2,
    })
}

async fn read_adapter_request(kind: Kind, socket: &mut TcpStream) -> Option<AdapterRecord> {
    match kind {
        Kind::Scgi => read_scgi_request(socket).await,
        Kind::Uwsgi => read_uwsgi_request(socket).await,
        _ => None,
    }
}

/// Build an application stub that keeps accepting connections and decodes
/// every SCGI netstring / uWSGI packet on each connection until EOF. Keeping
/// the connection open after a response lets tests prove whether the gateway
/// pools the connection or closes it (accepts vs decoded-request count).
async fn adapter_door<F>(kind: Kind, reply: F) -> Door
where
    F: Fn(&AdapterRecord) -> Vec<u8> + Send + Sync + 'static,
{
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let reply = Arc::new(reply);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        let reply = Arc::clone(&reply);
        tokio::spawn(async move {
            while let Some(record) = read_adapter_request(kind, &mut socket).await {
                push_hit(&hits, record.dump());
                let response = reply(&record);
                if socket.write_all(&response).await.is_err() {
                    break;
                }
                let _ = socket.flush().await;
            }
        });
    })
    .await;
    door.hits = hits;
    door
}

fn adapter_http(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn hit_count(door: &Door) -> usize {
    door.hits
        .lock()
        .unwrap_or_else(|err| err.into_inner())
        .len()
}

fn param_lines(dump: &str, name: &str) -> usize {
    let prefix = format!("{name}=");
    dump.lines()
        .filter(|line| line.starts_with(&prefix))
        .count()
}

/// One-shot SCGI/uWSGI responder for retry tests: reads one request and
/// answers 200 with `body`, then closes the connection.
async fn ok_adapter_door(kind: Kind, body: &'static str) -> Door {
    adapter_door(kind, move |_record| adapter_http("200 OK", body)).await
}

/// SCGI/uWSGI mock that reads the request, waits `delay`, then closes without
/// answering (a failing attempt that consumes the retry window).
async fn slow_adapter_close_door(kind: Kind, delay: Duration) -> Door {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            if let Some(record) = read_adapter_request(kind, &mut socket).await {
                push_hit(&hits, record.dump());
                tokio::time::sleep(delay).await;
            }
            drop(socket);
        });
    })
    .await;
    door.hits = hits;
    door
}

#[tokio::test]
async fn memcached_get_value_missing_and_other_method() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if socket.read_exact(&mut byte).await.is_err() {
                    return;
                }
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            push_hit(&hits, text.clone());
            let reply = if text.starts_with("get /box") {
                "VALUE /box 0 8\r\nbox-body\r\nEND\r\n"
            } else if text.starts_with("get stored") {
                "VALUE stored 0 11\r\nstored-body\r\nEND\r\n"
            } else if text.starts_with("get /gone") {
                "END\r\n"
            } else {
                "ERROR\r\n"
            };
            let _ = socket.write_all(reply.as_bytes()).await;
        });
    })
    .await;
    door.hits = hits;
    let root = tempfile::tempdir().unwrap();
    let root_text = root.path().to_string_lossy().replace('\\', "/");
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nmemcached_connect_timeout 2s;\nmemcached_read_timeout 2s;\nmemcached_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation /alias {{\nmemcached_pass {};\nmemcached_key stored;\n}}\nlocation / {{\nmemcached_pass {};\n}}\nlocation /plain {{\nroot {root_text};\n}}\n}}\n}}\n",
        door.addr, door.addr
    );
    let running = Running::boot(&text).await;
    let hit = ask(running.addr, &get("/box?x=1")).await;
    assert!(hit.contains("200"), "{hit}");
    assert_eq!(hit.matches("box-body").count(), 1, "{hit}");
    let keyed = ask(running.addr, &get("/alias")).await;
    assert!(keyed.contains("200"), "{keyed}");
    assert_eq!(keyed.matches("stored-body").count(), 1, "{keyed}");
    let missing = ask(running.addr, &get("/gone")).await;
    assert!(missing.contains("404"), "{missing}");
    let posted = ask(
        running.addr,
        "POST /box HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 0\r\n\r\n",
    )
    .await;
    assert!(posted.contains("405"), "{posted}");
    let dump = seen(&door);
    assert!(dump.contains("get /box"), "{dump}");
    assert!(!dump.contains("x=1"), "{dump}");
    assert!(dump.contains("get stored"), "{dump}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 3, "{dump}");
    running.stop().await;
    door.stop().await;
}

// ---------------------------------------------------------------------------
// MEMCACHED-01: nginx ngx_http_memcached_module open-source parity
// ---------------------------------------------------------------------------

/// One-request memcached mock. Reads `get <key>\r\n`, records the line and
/// writes the bytes produced by `reply`.
async fn memcached_door_on<F>(listener: TcpListener, reply: F) -> Door
where
    F: Fn(&str) -> Vec<u8> + Send + Sync + 'static,
{
    let reply = Arc::new(reply);
    let hits = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&hits);
    let mut door = accept_loop_on(listener, move |mut socket: TcpStream| {
        let reply = Arc::clone(&reply);
        let recorded = Arc::clone(&recorded);
        tokio::spawn(async move {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if socket.read_exact(&mut byte).await.is_err() {
                    return;
                }
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            let trimmed = text.trim_end_matches(['\r', '\n']).to_string();
            push_hit(&recorded, trimmed.clone());
            let response = reply(&trimmed);
            let _ = socket.write_all(&response).await;
        });
    })
    .await;
    door.hits = hits;
    door
}

async fn memcached_door<F>(reply: F) -> Door
where
    F: Fn(&str) -> Vec<u8> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    memcached_door_on(listener, reply).await
}

fn memcached_served_reply(line: &str) -> Vec<u8> {
    let key = line.strip_prefix("get ").unwrap_or("");
    if key.is_empty() {
        return b"END\r\n".to_vec();
    }
    format!("VALUE {key} 0 6\r\nserved\r\nEND\r\n").into_bytes()
}

async fn memcached_ipv4_bind_alias_available() -> bool {
    TcpListener::bind("127.0.0.2:0").await.is_ok()
}

#[tokio::test]
async fn memcached_gzip_flag_tests_value_flags_and_preserves_body() {
    let door = memcached_door(|line| {
        let key = line.strip_prefix("get ").unwrap_or("");
        let reply = match key {
            "/gz" => "VALUE /gz 4 9\r\ngzip-body\r\nEND\r\n",
            "/masked" => "VALUE /masked 12 12\r\nmasked-field\r\nEND\r\n",
            "/other" => "VALUE /other 8 11\r\nplain-field\r\nEND\r\n",
            "/zero" => "VALUE /zero 0 4\r\nzero\r\nEND\r\n",
            "/junk" => "VALUE /junk junk 4\r\njunk\r\nEND\r\n",
            "/badflag" => "VALUE /badflag xyz 4\r\nnope\r\nEND\r\n",
            _ => "ERROR\r\n",
        };
        reply.as_bytes().to_vec()
    })
    .await;
    let locations = format!(
        "location /gz {{ memcached_pass {0}; memcached_gzip_flag 4; }}\n\
         location /masked {{ memcached_pass {0}; memcached_gzip_flag 4; }}\n\
         location /other {{ memcached_pass {0}; memcached_gzip_flag 4; }}\n\
         location /zero {{ memcached_pass {0}; memcached_gzip_flag 4; }}\n\
         location /badflag {{ memcached_pass {0}; memcached_gzip_flag 4; }}\n\
         location /junk {{ memcached_pass {0}; }}",
        door.addr
    );
    let running = Running::boot(&conf_locations("", &locations)).await;

    // Flag 4 present: Content-Encoding: gzip with the stored bytes untouched.
    let gz = ask(running.addr, &get("/gz")).await;
    assert!(gz.starts_with("HTTP/1.1 200"), "{gz}");
    assert!(
        gz.to_ascii_lowercase().contains("content-encoding: gzip"),
        "{gz}"
    );
    assert!(gz.contains("\r\n\r\ngzip-body"), "{gz}");
    assert!(
        gz.to_ascii_lowercase().contains("content-length: 9"),
        "{gz}"
    );
    assert_eq!(gz.matches("gzip-body").count(), 1, "{gz}");

    // 12 & 4 != 0: a mask, not equality, selects gzip.
    let masked = ask(running.addr, &get("/masked")).await;
    assert!(masked.starts_with("HTTP/1.1 200"), "{masked}");
    assert!(
        masked
            .to_ascii_lowercase()
            .contains("content-encoding: gzip"),
        "{masked}"
    );
    assert!(masked.contains("\r\n\r\nmasked-field"), "{masked}");

    // Non-matching flags and zero flags do not add Content-Encoding.
    for (path, body) in [("/other", "plain-field"), ("/zero", "zero")] {
        let response = ask(running.addr, &get(path)).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert!(
            !response.to_ascii_lowercase().contains("content-encoding"),
            "{response}"
        );
        assert!(response.contains(&format!("\r\n\r\n{body}")), "{response}");
    }

    // Without memcached_gzip_flag nginx never parses the flags token, so a
    // non-numeric flags field is accepted and no encoding is announced.
    let junk = ask(running.addr, &get("/junk")).await;
    assert!(junk.starts_with("HTTP/1.1 200"), "{junk}");
    assert!(junk.contains("\r\n\r\njunk"), "{junk}");
    assert!(
        !junk.to_ascii_lowercase().contains("content-encoding"),
        "{junk}"
    );

    // With gzip_flag configured, invalid flags are an invalid response.
    let bad = ask(running.addr, &get("/badflag")).await;
    assert!(bad.starts_with("HTTP/1.1 502"), "{bad}");
    assert!(!bad.contains("nope"), "{bad}");

    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn memcached_head_is_allowed_and_sends_the_same_get() {
    let door = memcached_door(|line| {
        if line == "get /h" {
            b"VALUE /h 4 9\r\nhead-body\r\nEND\r\n".to_vec()
        } else {
            b"ERROR\r\n".to_vec()
        }
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!("memcached_pass {};\nmemcached_gzip_flag 4;", door.addr),
    ))
    .await;

    let head = ask(
        running.addr,
        "HEAD /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(
        head.to_ascii_lowercase().contains("content-encoding: gzip"),
        "{head}"
    );
    assert!(
        head.to_ascii_lowercase().contains("content-length: 9"),
        "{head}"
    );
    assert!(!head.contains("head-body"), "{head}");
    assert_eq!(seen(&door), "get /h", "{}", seen(&door));

    let full = ask(running.addr, &get("/h")).await;
    assert!(full.contains("head-body"), "{full}");

    // Other methods stay 405, as in the nginx handler.
    for method in ["POST", "PUT", "DELETE"] {
        let request = format!(
            "{method} /h HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 0\r\n\r\n"
        );
        let denied = ask(running.addr, &request).await;
        assert!(denied.starts_with("HTTP/1.1 405"), "{method}: {denied}");
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);

    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn memcached_malformed_replies_are_502_without_upstream_body() {
    let door = memcached_door(|line| {
        let key = line.strip_prefix("get ").unwrap_or("");
        let reply = match key {
            "/badkey" => "VALUE /other 4 10\r\nLEAKCANARY\r\nEND\r\n",
            "/badflags" => "VALUE /badflags xyz 10\r\nLEAKCANARY\r\nEND\r\n",
            "/badlen" => "VALUE /badlen 4 nope\r\nLEAKCANARY\r\nEND\r\n",
            "/trailing" => "VALUE /trailing 4 10 extra\r\nLEAKCANARY\r\nEND\r\n",
            "/neg" => "VALUE /neg 4 -10\r\nLEAKCANARY\r\nEND\r\n",
            "/bare" => "END\n",
            "/error" => "ERROR\r\n",
            "/short" => "VALUE /short 4 10\r\nLEAK",
            "/badend" => "VALUE /badend 4 10\r\nLEAKCANARY\r\nENDX\r\n",
            "/badcrlf" => "VALUE /badcrlf 4 10\r\nLEAKCANARYXXEND\r\n",
            _ => "ERROR\r\n",
        };
        reply.as_bytes().to_vec()
    })
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "memcached_pass {};\nmemcached_gzip_flag 4;\nmemcached_read_timeout 1s;",
            door.addr
        ),
    ))
    .await;
    for path in [
        "/badkey",
        "/badflags",
        "/badlen",
        "/trailing",
        "/neg",
        "/bare",
        "/error",
        "/short",
        "/badend",
        "/badcrlf",
    ] {
        let response = ask(running.addr, &get(path)).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{path}: {response}");
        assert!(!response.contains("LEAKCANARY"), "{path}: {response}");
    }
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn memcached_read_timeout_is_504_and_refused_connect_is_502() {
    let stall = stall_door().await;
    let running = Running::boot(&conf(
        "",
        &format!("memcached_pass {};\nmemcached_read_timeout 1s;", stall.addr),
    ))
    .await;
    let timed = ask(running.addr, &get("/slow")).await;
    assert!(timed.starts_with("HTTP/1.1 504"), "{timed}");
    running.stop().await;
    stall.stop().await;

    // Port 0 refuses immediately on every platform.
    let running = Running::boot(&conf("", "memcached_pass 127.0.0.1:0;")).await;
    let refused = ask(running.addr, &get("/dead")).await;
    assert!(refused.starts_with("HTTP/1.1 502"), "{refused}");
    running.stop().await;
}

#[tokio::test]
async fn memcached_next_upstream_not_found_and_invalid_response_retry() {
    let first = memcached_door(|line| match line.strip_prefix("get ").unwrap_or("") {
        "/notfound" | "/retry" => b"END\r\n".to_vec(),
        "/invalid" | "/invretry" => b"ERROR\r\n".to_vec(),
        _ => b"ERROR\r\n".to_vec(),
    })
    .await;
    let second = memcached_door(memcached_served_reply).await;
    let extra = format!(
        "upstream u_notfound {{ server {}; server {}; }}\n\
         upstream u_invalid {{ server {}; server {}; }}",
        first.addr, second.addr, first.addr, second.addr
    );
    let locations = "\
        location /notfound { memcached_pass u_notfound; }\n\
        location /retry { memcached_pass u_notfound; memcached_next_upstream not_found; }\n\
        location /invalid { memcached_pass u_invalid; }\n\
        location /invretry { memcached_pass u_invalid; memcached_next_upstream invalid_response; }";
    let running = Running::boot(&conf_locations(&extra, locations)).await;

    let not_found = ask(running.addr, &get("/notfound")).await;
    assert!(not_found.starts_with("HTTP/1.1 404"), "{not_found}");
    assert!(!not_found.contains("served"), "{not_found}");
    let retried = ask(running.addr, &get("/retry")).await;
    assert!(retried.starts_with("HTTP/1.1 200"), "{retried}");
    assert!(retried.contains("served"), "{retried}");

    let invalid = ask(running.addr, &get("/invalid")).await;
    assert!(invalid.starts_with("HTTP/1.1 502"), "{invalid}");
    assert!(!invalid.contains("served"), "{invalid}");
    let invalid_retried = ask(running.addr, &get("/invretry")).await;
    assert!(
        invalid_retried.starts_with("HTTP/1.1 200"),
        "{invalid_retried}"
    );
    assert!(invalid_retried.contains("served"), "{invalid_retried}");

    assert_eq!(first.accepts.load(Ordering::SeqCst), 4);
    assert_eq!(second.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn memcached_next_upstream_retries_error_timeout_with_tries_and_timeout_limits() {
    let stall = stall_door().await;
    let live = memcached_door(memcached_served_reply).await;
    let extra = format!(
        "upstream u_timeout {{ server {}; server {}; }}\n\
         upstream u_connect {{ server 127.0.0.1:0; server {}; }}",
        stall.addr, live.addr, live.addr
    );
    let locations = "\
        location /timeout-retry { memcached_pass u_timeout; memcached_next_upstream timeout; memcached_read_timeout 1s; }\n\
        location /timeout-limit { memcached_pass u_timeout; memcached_next_upstream timeout; memcached_read_timeout 1s; memcached_next_upstream_timeout 50ms; }\n\
        location /tries1 { memcached_pass u_timeout; memcached_next_upstream timeout; memcached_read_timeout 1s; memcached_next_upstream_tries 1; }\n\
        location /tries2 { memcached_pass u_timeout; memcached_next_upstream timeout; memcached_read_timeout 1s; memcached_next_upstream_tries 2; }\n\
        location /connect-default { memcached_pass u_connect; }\n\
        location /connect-off { memcached_pass u_connect; memcached_next_upstream off; }";
    let running = Running::boot(&conf_locations(&extra, locations)).await;

    let timeout_retried = ask(running.addr, &get("/timeout-retry")).await;
    assert!(
        timeout_retried.starts_with("HTTP/1.1 200"),
        "{timeout_retried}"
    );
    assert!(timeout_retried.contains("served"), "{timeout_retried}");

    let deadline_limited = ask(running.addr, &get("/timeout-limit")).await;
    assert!(
        deadline_limited.starts_with("HTTP/1.1 504"),
        "{deadline_limited}"
    );
    assert!(!deadline_limited.contains("served"), "{deadline_limited}");

    let one_try = ask(running.addr, &get("/tries1")).await;
    assert!(one_try.starts_with("HTTP/1.1 504"), "{one_try}");
    assert!(!one_try.contains("served"), "{one_try}");
    let two_tries = ask(running.addr, &get("/tries2")).await;
    assert!(two_tries.starts_with("HTTP/1.1 200"), "{two_tries}");
    assert!(two_tries.contains("served"), "{two_tries}");

    // error is part of nginx's default next_upstream error timeout set.
    let connect_retried = ask(running.addr, &get("/connect-default")).await;
    assert!(
        connect_retried.starts_with("HTTP/1.1 200"),
        "{connect_retried}"
    );
    assert!(connect_retried.contains("served"), "{connect_retried}");
    let off = ask(running.addr, &get("/connect-off")).await;
    assert!(off.starts_with("HTTP/1.1 502"), "{off}");
    assert!(!off.contains("served"), "{off}");

    assert_eq!(stall.accepts.load(Ordering::SeqCst), 4);
    assert_eq!(live.accepts.load(Ordering::SeqCst), 3);
    running.stop().await;
    stall.stop().await;
    live.stop().await;
}

#[tokio::test]
async fn memcached_error_page_interception_is_always_on() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("e404.html"), "custom-404-page").unwrap();
    std::fs::write(dir.path().join("e502.html"), "custom-502-page").unwrap();
    let root = dir.path().to_string_lossy().replace('\\', "/");
    let door = memcached_door(|line| {
        let key = line.strip_prefix("get ").unwrap_or("");
        let reply = match key {
            "/gone" => "END\r\n".to_string(),
            "/bad" => "ERROR\r\n".to_string(),
            _ => format!("VALUE {key} 0 4\r\nlive\r\nEND\r\n"),
        };
        reply.into_bytes()
    })
    .await;
    let extra = format!("root {root};\nerror_page 404 /e404.html;\nerror_page 502 /e502.html;");
    let locations = format!(
        "location / {{ memcached_pass {}; }}\nlocation /dead {{ memcached_pass 127.0.0.1:0; }}",
        door.addr
    );
    let running = Running::boot(&conf_locations(&extra, &locations)).await;

    for (path, status, page) in [
        ("/gone", "404", "custom-404-page"),
        ("/bad", "502", "custom-502-page"),
        ("/dead", "502", "custom-502-page"),
    ] {
        let response = ask(running.addr, &get(path)).await;
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{path}: {response}"
        );
        assert!(response.contains(page), "{path}: {response}");
        assert!(!response.contains("live"), "{path}: {response}");
    }
    let ok = ask(running.addr, &get("/ok")).await;
    assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
    assert!(ok.contains("live"), "{ok}");
    assert!(!ok.contains("custom-"), "{ok}");

    running.stop().await;
    door.stop().await;
}

async fn memcached_peer_door() -> (Door, Arc<Mutex<Vec<SocketAddr>>>) {
    let peers = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&peers);
    let door = accept_loop(move |mut socket: TcpStream| {
        let recorded = Arc::clone(&recorded);
        tokio::spawn(async move {
            if let Ok(peer) = socket.peer_addr() {
                recorded
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(peer);
            }
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if socket.read_exact(&mut byte).await.is_err() {
                    break;
                }
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            let key = text.trim().strip_prefix("get ").unwrap_or("");
            let response = format!("VALUE {key} 0 2\r\nok\r\nEND\r\n");
            let _ = socket.write_all(response.as_bytes()).await;
        });
    })
    .await;
    (door, peers)
}

fn recorded_peers(peers: &Arc<Mutex<Vec<SocketAddr>>>) -> Vec<SocketAddr> {
    peers.lock().unwrap_or_else(|err| err.into_inner()).clone()
}

#[tokio::test]
async fn memcached_bind_uses_configured_source_address_port_and_family() {
    // Wrong family: rejected before any connect attempt.
    let wrong = memcached_door(memcached_served_reply).await;
    let running = Running::boot(&conf(
        "",
        &format!("memcached_pass {};\nmemcached_bind [::1];", wrong.addr),
    ))
    .await;
    let rejected = ask(running.addr, &get("/family")).await;
    assert!(rejected.starts_with("HTTP/1.1 502"), "{rejected}");
    assert_eq!(wrong.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    wrong.stop().await;

    if !memcached_ipv4_bind_alias_available().await {
        return;
    }

    let (door, peers) = memcached_peer_door().await;
    let running = Running::boot(&conf(
        "",
        &format!("memcached_pass {};\nmemcached_bind 127.0.0.2;", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/bind")).await;
    assert!(
        response.starts_with("HTTP/1.1 200") && response.contains("ok"),
        "{response}"
    );
    let seen_peers = recorded_peers(&peers);
    assert_eq!(seen_peers.len(), 1, "{seen_peers:?}");
    assert_eq!(seen_peers[0].ip().to_string(), "127.0.0.2");
    assert_ne!(seen_peers[0].port(), 0);
    running.stop().await;

    // Explicit source port. The probe may be reused between drop and bind;
    // try a few fresh ports like the proxy_bind runtime test does.
    let mut bound = false;
    for _ in 0..3 {
        let probe = TcpListener::bind("127.0.0.2:0").await.unwrap();
        let source_port = probe.local_addr().unwrap().port();
        drop(probe);
        let running = Running::boot(&conf(
            "",
            &format!(
                "memcached_pass {};\nmemcached_bind 127.0.0.2:{source_port};",
                door.addr
            ),
        ))
        .await;
        let response = ask(running.addr, &get("/bind")).await;
        running.stop().await;
        if response.starts_with("HTTP/1.1 200") {
            let seen_peers = recorded_peers(&peers);
            assert_eq!(
                seen_peers.last(),
                Some(&SocketAddr::new("127.0.0.2".parse().unwrap(), source_port)),
                "{seen_peers:?}"
            );
            bound = true;
            break;
        }
    }
    assert!(bound, "не удалось занять свободный исходный порт");
    door.stop().await;

    // IPv6 source bind and target when the environment has ::1.
    if let Ok(listener) = TcpListener::bind("[::1]:0").await {
        let addr = listener.local_addr().unwrap();
        let door = memcached_door_on(listener, memcached_served_reply).await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "memcached_pass [::1]:{};\nmemcached_bind [::1];",
                addr.port()
            ),
        ))
        .await;
        let response = ask(running.addr, &get("/v6")).await;
        assert!(
            response.starts_with("HTTP/1.1 200") && response.contains("served"),
            "{response}"
        );
        assert!(seen(&door).contains("get /v6"), "{}", seen(&door));
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn memcached_socket_keepalive_reaches_the_outgoing_socket() {
    fn expect_tcp(stream: super::transport::Stream) -> TcpStream {
        match stream {
            super::transport::Stream::Tcp(socket) => socket,
            #[cfg(unix)]
            super::transport::Stream::Unix(_) => panic!("TCP stream expected"),
        }
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        while let Ok((socket, _)) = listener.accept().await {
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_secs(5)).await;
                drop(socket);
            });
        }
    });

    let plain = super::transport::connect_endpoint(&Endpoint::Tcp(addr), None, false)
        .await
        .unwrap();
    let plain = expect_tcp(plain);
    assert!(
        !socket2::SockRef::from(&plain).keepalive().unwrap(),
        "off must leave SO_KEEPALIVE disabled"
    );
    drop(plain);

    let kept = super::transport::connect_endpoint(&Endpoint::Tcp(addr), None, true)
        .await
        .unwrap();
    let kept = expect_tcp(kept);
    assert!(
        socket2::SockRef::from(&kept).keepalive().unwrap(),
        "on must enable SO_KEEPALIVE"
    );
    drop(kept);
    task.abort();
}

#[tokio::test]
async fn accept_then_drop_is_502_and_stall_is_504() {
    let dropped = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = socket.shutdown().await;
        });
    })
    .await;
    let running = Running::boot(&conf("", &format!("fastcgi_pass {};", dropped.addr))).await;
    let reset = ask(running.addr, &get("/app")).await;
    assert!(reset.contains("502"), "{reset}");
    running.stop().await;
    dropped.stop().await;

    let quiet = stall_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_connect_timeout 1s;\nfastcgi_read_timeout 1s;\nfastcgi_send_timeout 1s;\nfastcgi_pass {};",
            quiet.addr
        ),
    ))
    .await;
    let timed = ask(running.addr, &get("/app")).await;
    assert!(timed.contains("504"), "{timed}");
    running.stop().await;
    quiet.stop().await;
}

#[tokio::test]
async fn foreign_fastcgi_record_is_502() {
    let door = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(200)).await;
            let odd = fcgi_record(9, b"nope").unwrap();
            let _ = socket.write_all(&odd).await;
        });
    })
    .await;
    let running = Running::boot(&conf("", &format!("fastcgi_pass {};", door.addr))).await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.contains("502"), "{response}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn retry_only_before_a_response() {
    let dropped = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = socket.shutdown().await;
        });
    })
    .await;
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut live = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(200)).await;
            push_hit(&hits, "served".to_string());
            let page = "HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nfrom-second";
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    live.hits = hits;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            dropped.addr, live.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert_eq!(response.matches("from-second").count(), 1, "{response}");
    assert_eq!(seen(&live).matches("served").count(), 1, "{}", seen(&live));
    running.stop().await;
    dropped.stop().await;
    live.stop().await;

    let first_hits = Arc::new(Mutex::new(Vec::new()));
    let first_seen = Arc::clone(&first_hits);
    let mut first = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&first_seen);
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(200)).await;
            push_hit(&hits, "first".to_string());
            let page = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfrom-first";
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    first.hits = first_hits;
    let second = accept_loop(|_socket: TcpStream| {}).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            first.addr, second.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert_eq!(response.matches("from-first").count(), 1, "{response}");
    assert!(!response.contains("from-second"), "{response}");
    assert_eq!(second.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    first.stop().await;
    second.stop().await;
}

#[tokio::test]
async fn connect_tunnels_to_the_configured_upstream() {
    let hits = Arc::new(Mutex::new(Vec::new()));
    let seen_hits = Arc::clone(&hits);
    let mut door = accept_loop(move |mut socket: TcpStream| {
        let hits = Arc::clone(&seen_hits);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let Ok(Ok(n)) = timeout(Duration::from_secs(3), socket.read(&mut buf)).await else {
                return;
            };
            if n == 0 {
                return;
            }
            push_hit(&hits, String::from_utf8_lossy(&buf[..n]).into_owned());
            let _ = socket.write_all(&buf[..n]).await;
            let _ = socket.shutdown().await;
        });
    })
    .await;
    door.hits = hits;
    let root = tempfile::tempdir().unwrap();
    let root_text = root.path().to_string_lossy().replace('\\', "/");
    let text = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_pass http://{};\n}}\nlocation /plain {{\nroot {root_text};\n}}\n}}\n}}\n",
        door.addr
    );
    let running = Running::boot(&text).await;
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    socket
        .write_all(b"CONNECT evil.example:9 HTTP/1.1\r\nHost: evil.example:9\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    let mut tmp = [0u8; 1024];
    let head = loop {
        let n = timeout(Duration::from_secs(3), socket.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
    };
    let head_text = String::from_utf8_lossy(&raw[..head]).into_owned();
    assert!(head_text.contains("200"), "{head_text}");
    socket.write_all(b"ping-tunnel").await.unwrap();
    let mut echoed = raw[head + 4..].to_vec();
    let mut wait = Duration::from_secs(3);
    while !echoed.windows(11).any(|part| part == b"ping-tunnel") {
        let start = Instant::now();
        let n = timeout(wait, socket.read(&mut tmp)).await.unwrap().unwrap();
        if n == 0 {
            break;
        }
        echoed.extend_from_slice(&tmp[..n]);
        wait = wait.saturating_sub(start.elapsed());
        if wait.is_zero() {
            break;
        }
    }
    let echoed_text = String::from_utf8_lossy(&echoed);
    assert!(echoed_text.contains("ping-tunnel"), "{echoed_text}");
    assert_eq!(
        seen(&door).matches("ping-tunnel").count(),
        1,
        "{}",
        seen(&door)
    );
    drop(socket);

    let denied = ask(
        running.addr,
        "CONNECT /plain HTTP/1.1\r\nHost: evil.example:9\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(denied.contains("405"), "{denied}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);

    let limited = ask(
        running.addr,
        "CONNECT / HTTP/1.1\r\nHost: evil.example:9\r\nContent-Length: 8\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(limited.contains("413"), "{limited}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    door.stop().await;
}

#[test]
fn rejected_directive_names_itself_and_buffer_stays_unknown() {
    let base = "events { worker_connections 8; } http { server { listen 127.0.0.1:0; location / { ";
    let tail = " } } }";
    let rejected = load_err(&format!("{base}fastcgi_cache zone;{tail}"));
    assert!(rejected.contains("ещё не принимается"), "{rejected}");
    assert!(rejected.contains("fastcgi_cache"), "{rejected}");
    let unknown = load_err(&format!("{base}fastcgi_buffer_size 4k;{tail}"));
    assert!(unknown.contains("неизвестная директива"), "{unknown}");
    assert!(unknown.contains("fastcgi_buffer_size"), "{unknown}");
    let scgi_buf = load_err(&format!("{base}scgi_buffers 4 4k;{tail}"));
    assert!(scgi_buf.contains("неизвестная директива"), "{scgi_buf}");
    assert!(scgi_buf.contains("scgi_buffers"), "{scgi_buf}");
    let uwsgi_sock = load_err(&format!("{base}uwsgi_socket_sndbuf 4k;{tail}"));
    assert!(uwsgi_sock.contains("неизвестная директива"), "{uwsgi_sock}");
    let variable = load_err(&format!("{base}fastcgi_pass $host;{tail}"));
    assert!(
        variable.contains("переменные в fastcgi_pass ещё не принимается"),
        "{variable}"
    );
    let unix = load_err(&format!("{base}memcached_pass unix:/tmp/app.sock;{tail}"));
    assert!(unix.contains("ещё не принимается"), "{unix}");
    let both = load_err(&format!(
        "{base}proxy_pass http://127.0.0.1:9; uwsgi_pass 127.0.0.1:9;{tail}"
    ));
    assert!(both.contains("uwsgi_pass"), "{both}");
    assert!(both.contains("proxy_pass"), "{both}");
    let param = load_err(&format!("{base}fastcgi_param NOTE $nope;{tail}"));
    assert!(param.contains("ещё не принимается"), "{param}");
    assert!(!param.contains("NOTE"), "{param}");
    let timeout = load_err(&format!("{base}memcached_read_timeout 0;{tail}"));
    assert!(timeout.contains("memcached_read_timeout"), "{timeout}");
    let next = load_err(&format!("{base}fastcgi_next_upstream http_500;{tail}"));
    assert!(next.contains("ещё не принимается"), "{next}");
    assert!(next.contains("http_500"), "{next}");
}

#[tokio::test]
async fn trace_fastcgi_attempt_phases_and_bytes() {
    let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nfast-body";
    let page_body_at = page.find("\r\n\r\n").unwrap() + 4;
    let wire = Arc::new(Mutex::new(Vec::new()));
    let seen_wire = Arc::clone(&wire);
    let door = accept_loop(move |mut socket: TcpStream| {
        let seen_wire = Arc::clone(&seen_wire);
        tokio::spawn(async move {
            let raw = read_some(&mut socket, Duration::from_millis(100)).await;
            *seen_wire.lock().unwrap_or_else(|err| err.into_inner()) = raw;
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    let app = test_app(Kind::Fastcgi, vec![door.addr]);
    let body = "ping";
    let request = format!(
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let (response, spans) = ask_forward(app, &request).await;
    assert!(
        response.contains("200") && response.contains("fast-body"),
        "{response}"
    );

    let roots = named(&spans, "http.request");
    assert_eq!(roots.len(), 1, "{spans:?}");
    let attempts = named(&spans, "app.fastcgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.kind, SpanKind::Client);
    assert_eq!(attempt.parent_span_id, Some(roots[0].span_id));
    assert_eq!(attr_str(attempt, "app.kind"), Some("fastcgi"));
    assert_eq!(attr_i64(attempt, "attempt"), Some(1));
    assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(1));
    assert_eq!(attr_i64(attempt, "upstream.peer.index"), Some(0));
    let wire_len = wire.lock().unwrap_or_else(|err| err.into_inner()).len();
    assert!(wire_len > body.len());
    assert_eq!(attr_i64(attempt, "request.bytes"), Some(wire_len as i64));
    assert_eq!(attr_i64(attempt, "response.bytes"), Some(9));
    assert_eq!(attr_i64(attempt, "response.status_code"), Some(200));
    assert_eq!(attr_i64(attempt, "app.connect_timeout_ms"), Some(2_000));
    assert_eq!(attempt.outcome, "complete");
    assert_eq!(attr_str(attempt, "error.kind"), None);

    for (name, outcome) in [
        ("app.connect", "complete"),
        ("app.send_request", "complete"),
        ("app.response", "complete"),
        ("app.release_connection", "closed"),
    ] {
        let children = named(&spans, name);
        assert_eq!(children.len(), 1, "{name}: {spans:?}");
        assert_eq!(children[0].parent_span_id, Some(attempt.span_id), "{name}");
        assert_eq!(children[0].kind, SpanKind::Client, "{name}");
        assert_eq!(children[0].outcome, outcome, "{name}");
    }
    let send = named(&spans, "app.send_request")[0];
    assert_eq!(attr_i64(send, "request.bytes"), Some(wire_len as i64));
    let response_span = named(&spans, "app.response")[0];
    assert_eq!(attr_i64(response_span, "response.bytes"), Some(9));
    assert_eq!(attr_i64(response_span, "response.status_code"), Some(200));
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    let headers_phase = headers_phase[0];
    assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase.kind, SpanKind::Client);
    assert_eq!(headers_phase.outcome, "complete");
    assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(200));
    assert_eq!(
        attr_i64(headers_phase, "bytes_read"),
        Some(page_body_at as i64)
    );
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    let body_phase = body_phase[0];
    assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase.kind, SpanKind::Client);
    assert_eq!(body_phase.outcome, "complete");
    assert_eq!(attr_i64(body_phase, "response.bytes"), Some(9));
    assert_eq!(
        attr_i64(headers_phase, "bytes_read").unwrap()
            + attr_i64(body_phase, "response.bytes").unwrap(),
        page.len() as i64,
        "сумма фаз должна покрывать весь CGI stdout"
    );
    let release = named(&spans, "app.release_connection")[0];
    assert_eq!(attr_str(release, "error.kind"), None);
    assert_eq!(attr_bool(release, "error"), None);

    {
        let raw = wire.lock().unwrap_or_else(|err| err.into_inner());
        assert!(
            !raw.windows(11).any(|part| part == b"traceparent"),
            "FastCGI не должен получать traceparent"
        );
    }
    door.stop().await;
}

#[tokio::test]
async fn trace_fastcgi_attributes_do_not_leak_request_data() {
    let door = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nX-Secret: RESPONSE-HEADER-CANARY\r\nContent-Length: 20\r\n\r\nresponse-body-canary";
            let _ = socket.write_all(&fcgi_stdout(page)).await;
        });
    })
    .await;
    let mut app = test_app(Kind::Fastcgi, vec![door.addr]);
    app.params.push(Param {
        name: "PARAM-NAME-CANARY".into(),
        value: Template::literal("PARAM-VALUE-CANARY"),
        if_not_empty: false,
    });
    let body = "BODY-CANARY";
    let request = format!(
        "POST /PATH-CANARY?q=QUERY-CANARY HTTP/1.1\r\nHost: HOST-CANARY\r\nAuthorization: Bearer AUTH-CANARY\r\nCookie: sid=COOKIE-CANARY\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut parts = test_parts();
    parts.uri = "/PATH-CANARY".into();
    parts.args = "q=QUERY-CANARY".into();
    parts.request_uri = "/PATH-CANARY?q=QUERY-CANARY".into();
    parts.host = "HOST-CANARY".into();
    parts.method = "POST".into();
    parts.content_length = body.len().to_string();
    let (response, spans) = ask_forward_parts(app, &request, parts).await;
    assert!(
        response.contains("200") && response.contains("response-body-canary"),
        "{response}"
    );
    assert!(
        !named(&spans, "app.fastcgi.attempt").is_empty(),
        "{spans:?}"
    );
    assert_no_canary(
        &spans,
        &[
            "PATH-CANARY",
            "QUERY-CANARY",
            "HOST-CANARY",
            "AUTH-CANARY",
            "COOKIE-CANARY",
            "BODY-CANARY",
            "PARAM-NAME-CANARY",
            "PARAM-VALUE-CANARY",
            "RESPONSE-HEADER-CANARY",
            "response-body-canary",
        ],
    );
    door.stop().await;
}

#[tokio::test]
async fn trace_scgi_attempt_records_status_and_payload_bytes() {
    let body = "scgi-body";
    let page = format!(
        "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let page_body_at = page.find("\r\n\r\n").unwrap() + 4;
    let page_len = page.len();
    let door = accept_loop(move |mut socket: TcpStream| {
        let page = page.clone();
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let _ = socket.write_all(page.as_bytes()).await;
        });
    })
    .await;
    let mut app = test_app(Kind::Scgi, vec![door.addr]);
    app.params.push(Param {
        name: "SCGI-PARAM-NAME-CANARY".into(),
        value: Template::literal("SCGI-PARAM-VALUE-CANARY"),
        if_not_empty: false,
    });
    let mut parts = test_parts();
    parts.uri = "/SCGI-PATH-CANARY".into();
    parts.args = "q=SCGI-QUERY-CANARY".into();
    parts.request_uri = "/SCGI-PATH-CANARY?q=SCGI-QUERY-CANARY".into();
    let (response, spans) =
        ask_forward_parts(app, &get("/SCGI-PATH-CANARY?q=SCGI-QUERY-CANARY"), parts).await;
    assert!(
        response.contains("201") && response.contains(body),
        "{response}"
    );
    let attempts = named(&spans, "app.scgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.kind, SpanKind::Client);
    assert_eq!(attr_str(attempt, "app.kind"), Some("scgi"));
    assert_eq!(attr_i64(attempt, "response.status_code"), Some(201));
    assert_eq!(attr_i64(attempt, "response.bytes"), Some(body.len() as i64));
    assert_eq!(attempt.outcome, "complete");
    for name in [
        "app.connect",
        "app.send_request",
        "app.response",
        "app.release_connection",
    ] {
        let children = named(&spans, name);
        assert_eq!(children.len(), 1, "{name}: {spans:?}");
        assert_eq!(children[0].parent_span_id, Some(attempt.span_id), "{name}");
    }
    let response_span = named(&spans, "app.response")[0];
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    let headers_phase = headers_phase[0];
    assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase.outcome, "complete");
    assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(201));
    assert_eq!(
        attr_i64(headers_phase, "bytes_read"),
        Some(page_body_at as i64)
    );
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    let body_phase = body_phase[0];
    assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase.outcome, "complete");
    assert_eq!(
        attr_i64(body_phase, "response.bytes"),
        Some(body.len() as i64)
    );
    assert_eq!(
        attr_i64(headers_phase, "bytes_read").unwrap()
            + attr_i64(body_phase, "response.bytes").unwrap(),
        page_len as i64
    );
    assert_no_canary(
        &spans,
        &[
            "SCGI-PATH-CANARY",
            "SCGI-QUERY-CANARY",
            "SCGI-PARAM-NAME-CANARY",
            "SCGI-PARAM-VALUE-CANARY",
        ],
    );
    door.stop().await;
}

#[tokio::test]
async fn trace_uwsgi_attempt_records_status_and_payload_bytes() {
    let body = "uwsgi-body";
    let page = format!(
        "HTTP/1.1 202 Accepted\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let page_body_at = page.find("\r\n\r\n").unwrap() + 4;
    let page_len = page.len();
    let door = accept_loop(move |mut socket: TcpStream| {
        let page = page.clone();
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let _ = socket.write_all(page.as_bytes()).await;
        });
    })
    .await;
    let mut app = test_app(Kind::Uwsgi, vec![door.addr]);
    app.params.push(Param {
        name: "UWSGI-PARAM-NAME-CANARY".into(),
        value: Template::literal("UWSGI-PARAM-VALUE-CANARY"),
        if_not_empty: false,
    });
    let mut parts = test_parts();
    parts.uri = "/UWSGI-PATH-CANARY".into();
    parts.args = "q=UWSGI-QUERY-CANARY".into();
    parts.request_uri = "/UWSGI-PATH-CANARY?q=UWSGI-QUERY-CANARY".into();
    let (response, spans) =
        ask_forward_parts(app, &get("/UWSGI-PATH-CANARY?q=UWSGI-QUERY-CANARY"), parts).await;
    assert!(
        response.contains("202") && response.contains(body),
        "{response}"
    );
    let attempts = named(&spans, "app.uwsgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.kind, SpanKind::Client);
    assert_eq!(attr_str(attempt, "app.kind"), Some("uwsgi"));
    assert_eq!(attr_i64(attempt, "response.status_code"), Some(202));
    assert_eq!(attr_i64(attempt, "response.bytes"), Some(body.len() as i64));
    assert_eq!(attempt.outcome, "complete");
    let response_span = named(&spans, "app.response")[0];
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    let headers_phase = headers_phase[0];
    assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase.outcome, "complete");
    assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(202));
    assert_eq!(
        attr_i64(headers_phase, "bytes_read"),
        Some(page_body_at as i64)
    );
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    let body_phase = body_phase[0];
    assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase.outcome, "complete");
    assert_eq!(
        attr_i64(body_phase, "response.bytes"),
        Some(body.len() as i64)
    );
    assert_eq!(
        attr_i64(headers_phase, "bytes_read").unwrap()
            + attr_i64(body_phase, "response.bytes").unwrap(),
        page_len as i64
    );
    assert_no_canary(
        &spans,
        &[
            "UWSGI-PATH-CANARY",
            "UWSGI-QUERY-CANARY",
            "UWSGI-PARAM-NAME-CANARY",
            "UWSGI-PARAM-VALUE-CANARY",
        ],
    );
    door.stop().await;
}

#[tokio::test]
async fn trace_memcached_attempt_is_private_and_reports_size_and_404() {
    let value = "memcached-value-canary";
    let value_header_len = format!("VALUE MEMCACHED-KEY-CANARY 0 {}\r\n", value.len()).len();
    let door = accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            let mut line = Vec::new();
            let mut byte = [0u8; 1];
            loop {
                if socket.read_exact(&mut byte).await.is_err() {
                    return;
                }
                line.push(byte[0]);
                if byte[0] == b'\n' {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&line).into_owned();
            if text.contains("MEMCACHED-MISSING-KEY") {
                let _ = socket.write_all(b"END\r\n").await;
            } else {
                let reply = format!(
                    "VALUE MEMCACHED-KEY-CANARY 0 {}\r\n{value}\r\nEND\r\n",
                    value.len()
                );
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
    })
    .await;
    let mut parts = test_parts();
    parts.uri = "MEMCACHED-KEY-CANARY".into();
    let app = test_app(Kind::Memcached, vec![door.addr]);
    let (response, spans) = ask_forward_parts(app, &get("/MEMCACHED-KEY-CANARY"), parts).await;
    assert!(
        response.contains("200") && response.contains(value),
        "{response}"
    );
    let attempts = named(&spans, "app.memcached.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.kind, SpanKind::Client);
    assert_eq!(attr_str(attempt, "app.kind"), Some("memcached"));
    assert_eq!(attr_i64(attempt, "response.status_code"), Some(200));
    assert_eq!(
        attr_i64(attempt, "response.bytes"),
        Some(value.len() as i64)
    );
    assert_eq!(
        attr_i64(attempt, "request.bytes"),
        Some("get MEMCACHED-KEY-CANARY\r\n".len() as i64)
    );
    assert_eq!(attempt.outcome, "complete");
    let response_span = named(&spans, "app.response")[0];
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    let headers_phase = headers_phase[0];
    assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase.outcome, "complete");
    assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(200));
    assert_eq!(
        attr_i64(headers_phase, "bytes_read"),
        Some(value_header_len as i64)
    );
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    let body_phase = body_phase[0];
    assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase.outcome, "complete");
    assert_eq!(
        attr_i64(body_phase, "response.bytes"),
        Some(value.len() as i64)
    );
    assert_no_canary(&spans, &["MEMCACHED-KEY-CANARY", "memcached-value-canary"]);
    for name in [
        "app.connect",
        "app.send_request",
        "app.response",
        "app.release_connection",
    ] {
        let children = named(&spans, name);
        assert_eq!(children.len(), 1, "{name}: {spans:?}");
        assert_eq!(children[0].parent_span_id, Some(attempt.span_id), "{name}");
    }

    let mut parts = test_parts();
    parts.uri = "MEMCACHED-MISSING-KEY".into();
    let app = test_app(Kind::Memcached, vec![door.addr]);
    let (response, spans) = ask_forward_parts(app, &get("/MEMCACHED-MISSING-KEY"), parts).await;
    assert!(response.contains("404"), "{response}");
    let attempts = named(&spans, "app.memcached.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attr_i64(attempts[0], "response.status_code"), Some(404));
    assert_eq!(attr_i64(attempts[0], "response.bytes"), Some(0));
    assert_eq!(attempts[0].outcome, "complete");
    assert_no_canary(&spans, &["MEMCACHED-MISSING-KEY"]);
    let response_span = named(&spans, "app.response")[0];
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    let headers_phase = headers_phase[0];
    assert_eq!(headers_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase.outcome, "complete");
    assert_eq!(attr_i64(headers_phase, "response.status_code"), Some(404));
    assert_eq!(attr_i64(headers_phase, "bytes_read"), Some(5));
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    let body_phase = body_phase[0];
    assert_eq!(body_phase.parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase.outcome, "complete");
    assert_eq!(attr_i64(body_phase, "response.bytes"), Some(0));
    door.stop().await;
}

#[tokio::test]
async fn trace_retry_attempts_are_root_siblings_and_connect_error_is_typed() {
    // Порт 0 отвергает connect сразу и на всех платформах, в отличие от
    // только что освобождённого эфемерного порта (его может занять другой
    // listener, а на Windows закрытый loopback-порт может ждать SYN).
    let dead_addr = SocketAddr::from(([127, 0, 0, 1], 0));
    let body = "after-retry";
    let live = accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let page = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            let _ = socket.write_all(&fcgi_stdout(&page)).await;
        });
    })
    .await;
    let mut app = test_app(Kind::Fastcgi, vec![dead_addr, live.addr]);
    app.next_error = true;
    let (response, spans) = ask_forward(app, &get("/app")).await;
    assert!(
        response.contains("200") && response.contains(body),
        "{response}"
    );
    let roots = named(&spans, "http.request");
    assert_eq!(roots.len(), 1, "{spans:?}");
    let root_id = roots[0].span_id;
    let attempts = named(&spans, "app.fastcgi.attempt");
    assert_eq!(attempts.len(), 2, "{spans:?}");
    for (index, attempt) in attempts.iter().enumerate() {
        assert_eq!(attempt.parent_span_id, Some(root_id));
        assert_eq!(attr_i64(attempt, "attempt"), Some(index as i64 + 1));
        assert_eq!(attr_i64(attempt, "upstream.peer.index"), Some(index as i64));
        assert_eq!(attr_i64(attempt, "upstream.addrs_count"), Some(2));
    }
    assert_ne!(attempts[0].span_id, attempts[1].span_id);
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("connect"));
    assert_eq!(attr_i64(attempts[0], "response.status_code"), None);
    assert_eq!(attr_i64(attempts[0], "response.bytes"), None);
    assert_eq!(attempts[1].outcome, "complete");
    assert_eq!(attr_str(attempts[1], "error.kind"), None);

    let connects = named(&spans, "app.connect");
    assert_eq!(connects.len(), 2, "{spans:?}");
    let first = connects
        .iter()
        .find(|span| span.parent_span_id == Some(attempts[0].span_id))
        .expect("app.connect первой попытки");
    let second = connects
        .iter()
        .find(|span| span.parent_span_id == Some(attempts[1].span_id))
        .expect("app.connect второй попытки");
    assert_eq!(first.outcome, "error");
    assert_eq!(attr_str(first, "error.kind"), Some("connect"));
    assert_eq!(second.outcome, "complete");
    assert_eq!(
        named(&spans, "app.release_connection").len(),
        2,
        "{spans:?}"
    );
    let failed_responses = named(&spans, "app.response")
        .iter()
        .filter(|span| span.parent_span_id == Some(attempts[0].span_id))
        .count();
    assert_eq!(failed_responses, 0, "{spans:?}");
    live.stop().await;
}

#[tokio::test]
async fn trace_read_deadline_timeout_has_timeout_error_kind() {
    let quiet = stall_door().await;
    let mut app = test_app(Kind::Fastcgi, vec![quiet.addr]);
    app.read_timeout = Duration::from_millis(100);
    let (response, spans) = ask_forward(app, &get("/app")).await;
    assert!(response.contains("504"), "{response}");
    let attempts = named(&spans, "app.fastcgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.outcome, "timeout");
    assert_eq!(attr_str(attempt, "error.kind"), Some("timeout"));
    assert_eq!(attr_bool(attempt, "error"), Some(true));
    assert_eq!(named(&spans, "app.connect")[0].outcome, "complete");
    assert_eq!(named(&spans, "app.send_request")[0].outcome, "complete");
    let response_span = named(&spans, "app.response")[0];
    assert_eq!(response_span.parent_span_id, Some(attempt.span_id));
    assert_eq!(response_span.outcome, "timeout");
    assert_eq!(attr_str(response_span, "error.kind"), Some("timeout"));
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase[0].outcome, "timeout");
    assert_eq!(attr_str(headers_phase[0], "error.kind"), Some("timeout"));
    assert!(
        named(&spans, "app.response_body").is_empty(),
        "тело не начиналось до получения заголовков: {spans:?}"
    );
    let release = named(&spans, "app.release_connection");
    assert_eq!(release.len(), 1, "{spans:?}");
    assert_eq!(release[0].parent_span_id, Some(attempt.span_id));
    assert_eq!(release[0].outcome, "closed");
    quiet.stop().await;
}

#[tokio::test]
async fn trace_foreign_fastcgi_record_classifies_as_protocol_error() {
    let door = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let odd = fcgi_record(9, b"nope").unwrap();
            let _ = socket.write_all(&odd).await;
        });
    })
    .await;
    let app = test_app(Kind::Fastcgi, vec![door.addr]);
    let (response, spans) = ask_forward(app, &get("/app")).await;
    assert!(response.contains("502"), "{response}");
    let attempts = named(&spans, "app.fastcgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    assert_eq!(attempts[0].outcome, "error");
    assert_eq!(attr_str(attempts[0], "error.kind"), Some("protocol"));
    let response_span = named(&spans, "app.response")[0];
    assert_eq!(response_span.outcome, "error");
    assert_eq!(attr_str(response_span, "error.kind"), Some("protocol"));
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase[0].outcome, "error");
    assert_eq!(attr_str(headers_phase[0], "error.kind"), Some("protocol"));
    assert!(
        named(&spans, "app.response_body").is_empty(),
        "битый record до заголовков не открывает тело: {spans:?}"
    );
    let release = named(&spans, "app.release_connection");
    assert_eq!(release.len(), 1, "{spans:?}");
    assert_eq!(release[0].outcome, "closed");
    door.stop().await;
}

#[tokio::test]
async fn trace_cancelled_attempt_is_aborted_and_releases_connection() {
    let quiet = stall_door().await;
    let app = test_app(Kind::Fastcgi, vec![quiet.addr]);
    let (root, captured) = crate::trace::build_test_root("http.request", 1, None, true, 1_000, 64);
    let root_ctx = root.context();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (socket, _peer) = listener.accept().await.unwrap();
        let io = hyper_util::rt::TokioIo::new(socket);
        let service =
            hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
                let app = app.clone();
                let ctx = root_ctx.clone();
                async move {
                    let response = crate::trace::in_context(ctx, async move {
                        let http_vars = crate::vars::HttpVars::default();
                        let mut req = crate::vars::Req::from_parts(
                            test_parts(),
                            hyper::HeaderMap::new(),
                            &http_vars,
                        );
                        super::forward(
                            request,
                            &app,
                            &mut req,
                            1_048_576,
                            &crate::config::ClientBody::default(),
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
    socket.write_all(get("/app").as_bytes()).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(2);
    while quiet.accepts.load(Ordering::SeqCst) == 0 {
        assert!(Instant::now() < deadline, "апстрим не получил connect");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    server.abort();
    let _ = server.await;
    drop(socket);
    root.finish();

    let mut spans = Vec::new();
    {
        let batches = captured.lock().unwrap_or_else(|err| err.into_inner());
        for batch in batches.iter() {
            spans.extend(batch.spans.iter().cloned());
        }
    }
    let attempts = named(&spans, "app.fastcgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.outcome, "aborted");
    assert_eq!(named(&spans, "app.connect")[0].outcome, "complete");
    assert_eq!(named(&spans, "app.send_request")[0].outcome, "complete");
    let response_span = named(&spans, "app.response");
    assert_eq!(response_span.len(), 1, "{spans:?}");
    assert_eq!(response_span[0].outcome, "aborted");
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    assert_eq!(
        headers_phase[0].parent_span_id,
        Some(response_span[0].span_id)
    );
    assert_eq!(headers_phase[0].outcome, "aborted");
    assert!(
        named(&spans, "app.response_body").is_empty(),
        "отмена до заголовков не открывает тело: {spans:?}"
    );
    let release = named(&spans, "app.release_connection");
    assert_eq!(release.len(), 1, "{spans:?}");
    assert_eq!(release[0].parent_span_id, Some(attempt.span_id));
    assert_eq!(release[0].outcome, "closed");
    quiet.stop().await;
}

#[tokio::test]
async fn trace_fastcgi_body_timeout_classifies_in_body_phase() {
    let header = "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n";
    let header_len = header.len();
    let door = accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let record = fcgi_record(FCGI_STDOUT, header.as_bytes()).unwrap();
            let _ = socket.write_all(&record).await;
            tokio::time::sleep(Duration::from_secs(30)).await;
            drop(socket);
        });
    })
    .await;
    let mut app = test_app(Kind::Fastcgi, vec![door.addr]);
    // Мок сначала дочитывает запрос (idle 100 мс), затем шлёт заголовок;
    // 300 мс хватает на заголовок, но не на тело.
    app.read_timeout = Duration::from_millis(300);
    let (response, spans) = ask_forward(app, &get("/app")).await;
    assert!(response.contains("504"), "{response}");
    let attempts = named(&spans, "app.fastcgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.outcome, "timeout");
    assert_eq!(attr_str(attempt, "error.kind"), Some("timeout"));
    let response_span = named(&spans, "app.response")[0];
    assert_eq!(response_span.outcome, "timeout");
    assert_eq!(attr_str(response_span, "error.kind"), Some("timeout"));
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase[0].outcome, "complete");
    assert_eq!(
        attr_i64(headers_phase[0], "response.status_code"),
        Some(200)
    );
    assert_eq!(
        attr_i64(headers_phase[0], "bytes_read"),
        Some(header_len as i64)
    );
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    assert_eq!(body_phase[0].parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase[0].outcome, "timeout");
    assert_eq!(attr_str(body_phase[0], "error.kind"), Some("timeout"));
    door.stop().await;
}

#[tokio::test]
async fn trace_scgi_body_eof_classifies_io_error_in_body_phase() {
    let header = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n";
    let header_len = header.len();
    let door = accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_some(&mut socket, Duration::from_millis(100)).await;
            let mut response = header.to_vec();
            response.extend_from_slice(b"ab");
            let _ = socket.write_all(&response).await;
            let _ = socket.shutdown().await;
        });
    })
    .await;
    let app = test_app(Kind::Scgi, vec![door.addr]);
    let (response, spans) = ask_forward(app, &get("/app")).await;
    assert!(response.contains("502"), "{response}");
    let attempts = named(&spans, "app.scgi.attempt");
    assert_eq!(attempts.len(), 1, "{spans:?}");
    let attempt = attempts[0];
    assert_eq!(attempt.outcome, "error");
    assert_eq!(attr_str(attempt, "error.kind"), Some("io"));
    let response_span = named(&spans, "app.response")[0];
    assert_eq!(response_span.outcome, "error");
    assert_eq!(attr_str(response_span, "error.kind"), Some("io"));
    let headers_phase = named(&spans, "app.response_headers");
    assert_eq!(headers_phase.len(), 1, "{spans:?}");
    assert_eq!(headers_phase[0].parent_span_id, Some(response_span.span_id));
    assert_eq!(headers_phase[0].outcome, "complete");
    assert_eq!(
        attr_i64(headers_phase[0], "response.status_code"),
        Some(200)
    );
    assert_eq!(
        attr_i64(headers_phase[0], "bytes_read"),
        Some(header_len as i64)
    );
    let body_phase = named(&spans, "app.response_body");
    assert_eq!(body_phase.len(), 1, "{spans:?}");
    assert_eq!(body_phase[0].parent_span_id, Some(response_span.span_id));
    assert_eq!(body_phase[0].outcome, "error");
    assert_eq!(attr_str(body_phase[0], "error.kind"), Some("io"));
    door.stop().await;
}

#[tokio::test]
async fn trace_no_upstream_reports_error_kind() {
    let app = test_app(Kind::Uwsgi, Vec::new());
    let (response, spans) = ask_forward(app, &get("/app")).await;
    assert!(response.contains("502"), "{response}");
    let roots = named(&spans, "http.request");
    assert_eq!(roots.len(), 1, "{spans:?}");
    let forwards = named(&spans, "app.forward");
    assert_eq!(forwards.len(), 1, "{spans:?}");
    assert_eq!(forwards[0].kind, SpanKind::Client);
    assert_eq!(forwards[0].parent_span_id, Some(roots[0].span_id));
    assert_eq!(attr_str(forwards[0], "app.kind"), Some("uwsgi"));
    assert_eq!(forwards[0].outcome, "error");
    assert_eq!(attr_str(forwards[0], "error.kind"), Some("no_upstream"));
    assert!(named(&spans, "app.uwsgi.attempt").is_empty(), "{spans:?}");
}

#[tokio::test]
async fn fastcgi_keep_conn_pools_only_with_upstream_keepalive() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let addr = door.addr;

    // on + upstream keepalive N: sequential requests share one TCP connection.
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {addr}; keepalive 2; }}\nfastcgi_keep_conn on;"),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("pool-ok").count(), 1, "{response}");
    }
    running.stop().await;
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);

    // default off: upstream keepalive alone does not pool FastCGI connections.
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {addr}; keepalive 2; }}"),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
    }
    running.stop().await;
    assert_eq!(door.accepts.load(Ordering::SeqCst), 3);
    assert_eq!(door.requests.load(Ordering::SeqCst), 4);

    // on, but upstream block has no keepalive N -> no pool.
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {addr}; }}\nfastcgi_keep_conn on;"),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
    }
    running.stop().await;
    assert_eq!(door.accepts.load(Ordering::SeqCst), 5);
    assert_eq!(door.requests.load(Ordering::SeqCst), 6);

    // direct fastcgi_pass addr: there is no upstream keepalive module, so
    // even keep_conn on closes after the response (as nginx).
    let running = Running::boot(&conf(
        "",
        &format!("fastcgi_keep_conn on;\nfastcgi_pass {addr};"),
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
    }
    running.stop().await;
    assert_eq!(door.accepts.load(Ordering::SeqCst), 7);
    assert_eq!(door.requests.load(Ordering::SeqCst), 8);
    // BEGIN_REQUEST.flags (байт 10 записи BEGIN): FCGI_KEEP_CONN = 1
    // только при fastcgi_keep_conn on, независимо от наличия пула.
    assert_eq!(door.raw(0)[10], 1, "on + upstream keepalive");
    assert_eq!(door.raw(2)[10], 0, "default off");
    assert_eq!(door.raw(4)[10], 1, "on without upstream keepalive");
    assert_eq!(door.raw(6)[10], 1, "on with direct fastcgi_pass");
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_keepalive_idle_timeout_expires_pooled_connection() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 2; keepalive_timeout 150ms; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    let second = ask(running.addr, &get("/app")).await;
    assert!(first.contains("200"), "{first}");
    assert!(second.contains("200"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let third = ask(running.addr, &get("/app")).await;
    assert!(third.contains("200"), "{third}");
    assert_eq!(third.matches("pool-ok").count(), 1, "{third}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 3);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_server_closed_idle_connection_reconnects() {
    let door = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                let _ = socket.write_all(&fcgi_stdout(FCGI_PAGE)).await;
            }
            // Сервер закрывает соединение сразу после ответа, как
            // FastCGI-сервер без keep_conn.
        });
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("200"), "{first}");
    // Дать FIN дойти до пула: acquire/release увидят EOF и не переиспользуют.
    tokio::time::sleep(Duration::from_millis(80)).await;
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(second.matches("pool-ok").count(), 1, "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

fn load_ok(text: &str) -> crate::Config {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path).unwrap()
}

#[test]
fn fastcgi_param_accepts_only_if_not_empty_as_third_argument() {
    let ok = load_err(&conf(
        "",
        "fastcgi_pass 127.0.0.1:9; fastcgi_param HTTPS $https if_not_empty;",
    ));
    assert!(ok.is_empty(), "{ok}");
    let plain = load_err(&conf(
        "",
        "fastcgi_pass 127.0.0.1:9; fastcgi_param HTTPS $https;",
    ));
    assert!(plain.is_empty(), "{plain}");

    for bad in [
        "fastcgi_param A v other;",
        "fastcgi_param A v IF_NOT_EMPTY;",
        "fastcgi_param A v if_not_empty extra;",
        "fastcgi_param A;",
        "fastcgi_param A v not_empty;",
    ] {
        let err = load_err(&conf("", &format!("fastcgi_pass 127.0.0.1:9; {bad}")));
        assert!(!err.is_empty(), "{bad} must be rejected");
    }
    // Значение-шаблон по-прежнему валидируется, в том числе с if_not_empty.
    let unknown = load_err(&conf(
        "",
        "fastcgi_pass 127.0.0.1:9; fastcgi_param A $nope if_not_empty;",
    ));
    assert!(unknown.contains("ещё не принимается"), "{unknown}");
    assert!(!unknown.contains(" A "), "{unknown}");
}

#[tokio::test]
async fn fastcgi_param_if_not_empty_skips_only_empty_values() {
    let door = params_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_param HTTP_X_OPTIONAL $http_x_optional if_not_empty;\nfastcgi_param MISSING $http_x_nope if_not_empty;\nfastcgi_param EMPTY \"\" if_not_empty;\nfastcgi_param ALWAYS always-value;\nfastcgi_param STOCK_EMPTY \"\";",
            door.addr
        ),
    ))
    .await;

    let response = ask(running.addr, &get("/app?x=1")).await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    for absent in ["HTTP_X_OPTIONAL", "MISSING", "EMPTY"] {
        assert!(
            !dump
                .lines()
                .any(|line| line.starts_with(&format!("{absent}="))),
            "if_not_empty must omit {absent}: {dump}"
        );
    }
    // Два аргумента сохраняют прежнее поведение: пустое значение уходит.
    assert_eq!(dump_value(&dump, "ALWAYS"), "always-value", "{dump}");
    assert!(
        dump.lines().any(|line| line == "STOCK_EMPTY="),
        "without if_not_empty an empty value is still sent: {dump}"
    );

    // Непустое значение отправляется под исходным именем и в исходном виде.
    let with_header = ask(
        running.addr,
        "GET /app HTTP/1.1\r\nHost: t\r\nX-Optional: here\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(with_header.contains("200"), "{with_header}");
    let dump = last_dump(&door);
    assert_eq!(dump_value(&dump, "HTTP_X_OPTIONAL"), "here", "{dump}");
    assert_eq!(dump_value(&dump, "ALWAYS"), "always-value", "{dump}");
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_param_names_override_defaults_case_insensitively() {
    let door = params_door().await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_param script_filename /custom/script.php;\nfastcgi_param Query_String from-qs;\nfastcgi_param Http_X_Canary yes;",
            door.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "GET /app?x=1 HTTP/1.1\r\nHost: t\r\nX-Canary: client\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(response.contains("200"), "{response}");
    let dump = last_dump(&door);
    // nginx skips a built-in default when an explicit parameter matches its
    // name case-insensitively and preserves the spelling from the config.
    assert!(
        !dump
            .lines()
            .any(|line| line.starts_with("SCRIPT_FILENAME=")),
        "default SCRIPT_FILENAME must be skipped: {dump}"
    );
    assert_eq!(
        dump_value(&dump, "script_filename"),
        "/custom/script.php",
        "{dump}"
    );
    assert!(
        !dump.lines().any(|line| line.starts_with("QUERY_STRING=")),
        "default QUERY_STRING must be skipped: {dump}"
    );
    assert_eq!(dump_value(&dump, "Query_String"), "from-qs", "{dump}");
    assert!(
        !dump.lines().any(|line| line.starts_with("HTTP_X_CANARY=")),
        "derived header must be skipped when explicitly configured: {dump}"
    );
    assert_eq!(dump_value(&dump, "Http_X_Canary"), "yes", "{dump}");
    // Other built-in defaults remain.
    assert_eq!(dump_value(&dump, "REQUEST_METHOD"), "GET", "{dump}");
    assert_eq!(dump_value(&dump, "REQUEST_URI"), "/app?x=1", "{dump}");
    running.stop().await;
    door.stop().await;
}

#[test]
fn fastcgi_pass_unix_socket_is_parsed_and_validated_cross_platform() {
    let config = load_ok(&conf("", "fastcgi_pass unix:/run/php/php-fpm.sock;"));
    let app = config.sites[0].locations[0].app.as_ref().unwrap();
    assert_eq!(
        app.test_endpoints(),
        &[Endpoint::Unix(std::path::PathBuf::from(
            "/run/php/php-fpm.sock"
        ))]
    );

    // URI-схема нечувствительна к регистру, как и проверка unix: раньше.
    let config = load_ok(&conf("", "fastcgi_pass UNIX:/tmp/php.sock;"));
    let app = config.sites[0].locations[0].app.as_ref().unwrap();
    assert_eq!(
        app.test_endpoints(),
        &[Endpoint::Unix(std::path::PathBuf::from("/tmp/php.sock"))]
    );

    for bad in [
        "unix:",
        "unix:relative.sock",
        "unix:./relative.sock",
        "unix:/tmp/with\u{1}control.sock",
        "unix:/tmp/with\0nul.sock",
    ] {
        let err = load_err(&conf("", &format!("fastcgi_pass {bad};")));
        assert!(
            err.contains("unix:/путь"),
            "{bad:?} must be rejected as an invalid unix path: {err}"
        );
    }
    // SCGI and uWSGI also support Unix sockets in nginx (same Endpoint and
    // transport as FastCGI); memcached keeps the previous rejection.
    for directive in ["scgi_pass", "uwsgi_pass"] {
        let config = load_ok(&conf("", &format!("{directive} UNIX:/tmp/app.sock;")));
        let app = config.sites[0].locations[0].app.as_ref().unwrap();
        assert_eq!(
            app.test_endpoints(),
            &[Endpoint::Unix(std::path::PathBuf::from("/tmp/app.sock"))]
        );
        let err = load_err(&conf("", &format!("{directive} unix:relative.sock;")));
        assert!(err.contains("unix:/путь"), "{directive}: {err}");
    }
    let err = load_err(&conf("", "memcached_pass unix:/tmp/app.sock;"));
    assert!(err.contains("ещё не принимается"), "{err}");
}

#[test]
fn fastcgi_pass_hostname_resolves_to_tcp_peers_at_config_load() {
    let config = load_ok(&conf("", "fastcgi_pass localhost:9000;"));
    let app = config.sites[0].locations[0].app.as_ref().unwrap();
    let endpoints = app.test_endpoints();
    assert!(!endpoints.is_empty(), "localhost must resolve");
    assert!(
        endpoints.contains(&Endpoint::Tcp("127.0.0.1:9000".parse().unwrap())),
        "{endpoints:?}"
    );
    assert!(endpoints
        .iter()
        .all(|endpoint| matches!(endpoint, Endpoint::Tcp(addr) if addr.port() == 9000)));

    // Числовой IP и IP:port идут прежним путём без DNS.
    let config = load_ok(&conf("", "fastcgi_pass 127.0.0.1:9001;"));
    let app = config.sites[0].locations[0].app.as_ref().unwrap();
    assert_eq!(
        app.test_endpoints(),
        &[Endpoint::Tcp("127.0.0.1:9001".parse().unwrap())]
    );
    // Резолв на загрузке конфигурации: неразрешимое имя — ConfigError.
    let err = load_err(&conf(
        "",
        "fastcgi_pass nginr-unresolved-host.invalid:9000;",
    ));
    assert!(
        err.contains("разреш") || err.contains("разреша"),
        "unresolved hostname must be a config error: {err}"
    );
    // Голое имя без порта остаётся именем upstream (и здесь его нет).
    let err = load_err(&conf("", "fastcgi_pass php_backend;"));
    assert!(err.contains("нет upstream php_backend"), "{err}");
}

#[tokio::test]
async fn fastcgi_pass_missing_unix_socket_is_bad_gateway() {
    // Absolute Unix-style path on every platform: on Windows the parser must
    // still accept the config (like --test), and the runtime connect fails.
    let running = Running::boot(&conf(
        "",
        "fastcgi_pass unix:/nonexistent/nginr-php-missing.sock;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(
        response.starts_with("HTTP/1.1 502"),
        "missing unix socket must be an upstream error: {response}"
    );
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn fastcgi_pass_unix_socket_carries_the_same_fastcgi_request() {
    use tokio::net::UnixListener;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("php.sock");
    let listener = UnixListener::bind(&path).unwrap();
    let hits: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&hits);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else {
                break;
            };
            let hits = Arc::clone(&seen);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut tmp = [0u8; 4096];
                loop {
                    match timeout(Duration::from_millis(80), socket.read(&mut tmp)).await {
                        Ok(Ok(0)) | Err(_) => break,
                        Ok(Ok(n)) => raw.extend_from_slice(&tmp[..n]),
                        Ok(Err(_)) => break,
                    }
                }
                let dump = fcgi_params(&raw)
                    .into_iter()
                    .map(|(name, value)| format!("{name}={value}"))
                    .collect::<Vec<_>>()
                    .join("\n");
                push_hit(&hits, dump);
                let page = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 7\r\n\r\nunix-ok";
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            });
        }
    });

    let running = Running::boot(&conf("", &format!("fastcgi_pass unix:{};", path.display()))).await;
    let response = ask(running.addr, &get("/app?x=1")).await;
    assert!(response.contains("200 OK"), "{response}");
    assert!(response.contains("unix-ok"), "{response}");
    let dump = last_dump_from(&hits);
    assert_eq!(dump_value(&dump, "REQUEST_METHOD"), "GET", "{dump}");
    assert_eq!(dump_value(&dump, "REQUEST_URI"), "/app?x=1", "{dump}");
    assert_eq!(dump_value(&dump, "QUERY_STRING"), "x=1", "{dump}");
    assert!(dump_value(&dump, "SCRIPT_NAME") == "/app", "{dump}");
    running.stop().await;
    task.abort();
}

#[cfg(unix)]
fn last_dump_from(hits: &Arc<Mutex<Vec<String>>>) -> String {
    hits.lock()
        .unwrap_or_else(|err| err.into_inner())
        .last()
        .cloned()
        .unwrap_or_default()
}

#[tokio::test]
async fn fastcgi_stale_pooled_connection_is_retried_once() {
    let next_conn = Arc::new(AtomicU32::new(0));
    let stale_hit = Arc::new(AtomicU32::new(0));
    let opened = Arc::clone(&next_conn);
    let saw = Arc::clone(&stale_hit);
    let door = accept_loop(move |mut socket: TcpStream| {
        let index = opened.fetch_add(1, Ordering::SeqCst);
        let saw = Arc::clone(&saw);
        tokio::spawn(async move {
            if index == 0 {
                if read_fcgi_request(&mut socket).await.is_some() {
                    let _ = socket.write_all(&fcgi_stdout(FCGI_PAGE)).await;
                }
                // Соединение лежит в пуле. Когда клиент переиспользует его
                // и пришлёт следующий запрос, сервер закроет сокет, не
                // ответив (сервер закрыл idle-соединение в гонке с запросом).
                let mut probe = [0u8; 1];
                if matches!(socket.read(&mut probe).await, Ok(n) if n > 0) {
                    saw.fetch_add(1, Ordering::SeqCst);
                }
            } else if read_fcgi_request(&mut socket).await.is_some() {
                let _ = socket.write_all(&fcgi_stdout(FCGI_FAILOVER)).await;
            }
        });
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("200"), "{first}");
    assert_eq!(first.matches("pool-ok").count(), 1, "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(
        second.matches("failover-ok").count(),
        1,
        "second request must be retried on a fresh connection: {second}"
    );
    assert_eq!(
        stale_hit.load(Ordering::SeqCst),
        1,
        "second request must first be sent on the pooled connection"
    );
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_incomplete_response_is_error_and_not_pooled() {
    let requests = Arc::new(AtomicU32::new(0));
    let count = Arc::clone(&requests);
    let door = accept_loop(move |mut socket: TcpStream| {
        let count = Arc::clone(&count);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                count.fetch_add(1, Ordering::SeqCst);
                let page = "HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npartial";
                let record = fcgi_record(FCGI_STDOUT, page.as_bytes()).unwrap();
                let _ = socket.write_all(&record).await;
                // Нет FCGI_END_REQUEST: соединение просто закрывается.
            }
        });
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("502"), "{response}");
        assert!(!response.contains("partial"), "{response}");
    }
    assert_eq!(requests.load(Ordering::SeqCst), 2);
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_error_end_or_bad_cgi_head_is_not_pooled() {
    // END_REQUEST с protocolStatus != REQUEST_COMPLETE: ошибка протокола,
    // соединение не возвращается в пул.
    let door = keepalive_door(|n, _raw| async move {
        if n == 0 {
            let mut out = fcgi_record(
                FCGI_STDOUT,
                b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npool-ok",
            )
            .unwrap();
            out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 1, 0, 0, 0]).unwrap());
            out
        } else {
            fcgi_stdout(FCGI_PAGE)
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("502"), "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(second.matches("pool-ok").count(), 1, "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;

    // Валидный END_REQUEST, но битый CGI-заголовок: 502 и тоже без пула.
    let door = keepalive_door(|n, _raw| async move {
        if n == 0 {
            fcgi_stdout("NOT-A-STATUS-LINE 200 OK\r\nContent-Length: 2\r\n\r\nno")
        } else {
            fcgi_stdout(FCGI_PAGE)
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("502"), "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("200"), "{second}");
    assert_eq!(second.matches("pool-ok").count(), 1, "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_keepalive_max_idle_evicts_oldest() {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let waiting = Arc::clone(&barrier);
    let door = keepalive_door(move |n, _raw| {
        let barrier = Arc::clone(&waiting);
        async move {
            if n < 2 {
                // Оба первых запроса должны попасть на разные соединения.
                let _ = timeout(Duration::from_secs(3), barrier.wait()).await;
            }
            fcgi_stdout(FCGI_PAGE)
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 1; keepalive_timeout 30s; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let request = get("/app");
    let (first, second) = timeout(Duration::from_secs(8), async {
        tokio::join!(ask(running.addr, &request), ask(running.addr, &request))
    })
    .await
    .unwrap();
    assert!(first.contains("200"), "{first}");
    assert!(second.contains("200"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    // keepalive 1: после двух параллельных ответов в пуле остаётся только
    // одно соединение, самое старое вытеснено и закрыто.
    let deadline = Instant::now() + Duration::from_secs(2);
    while door.closed.load(Ordering::SeqCst) < 1 {
        assert!(
            Instant::now() < deadline,
            "вытесненное idle-соединение не закрыто"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let third = ask(running.addr, &get("/app")).await;
    assert!(third.contains("200"), "{third}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 3);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_concurrent_requests_use_separate_connections() {
    let barrier = Arc::new(tokio::sync::Barrier::new(2));
    let waiting = Arc::clone(&barrier);
    let door = keepalive_door(move |n, _raw| {
        let barrier = Arc::clone(&waiting);
        async move {
            if n < 2 {
                let _ = timeout(Duration::from_secs(3), barrier.wait()).await;
            }
            fcgi_stdout(FCGI_PAGE)
        }
    })
    .await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let request = get("/app");
    let (first, second) = timeout(Duration::from_secs(8), async {
        tokio::join!(ask(running.addr, &request), ask(running.addr, &request))
    })
    .await
    .unwrap();
    assert!(first.contains("200"), "{first}");
    assert!(second.contains("200"), "{second}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    // После завершения оба соединения idle и переиспользуются по очереди.
    let third = ask(running.addr, &get("/app")).await;
    let fourth = ask(running.addr, &get("/app")).await;
    assert!(third.contains("200"), "{third}");
    assert!(fourth.contains("200"), "{fourth}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 4);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_upstream_pools_are_isolated_by_group_and_addr() {
    // Разные upstream-блоки -> разные mock-серверы: каждый пул свой.
    let door_a = keepalive_door(|_n, _raw| async {
        fcgi_stdout("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfrom-a")
    })
    .await;
    let door_b = keepalive_door(|_n, _raw| async {
        fcgi_stdout("HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nfrom-b")
    })
    .await;
    let running = Running::boot(&conf_locations(
        &format!(
            "upstream a {{ server {}; keepalive 4; }}\nupstream b {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door_a.addr, door_b.addr
        ),
        "location /a { fastcgi_pass a; }\nlocation /b { fastcgi_pass b; }",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/a")).await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("from-a").count(), 1, "{response}");
        let response = ask(running.addr, &get("/b")).await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("from-b").count(), 1, "{response}");
    }
    assert_eq!(door_a.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(door_b.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(door_a.requests.load(Ordering::SeqCst), 2);
    assert_eq!(door_b.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door_a.stop().await;
    door_b.stop().await;

    // Два upstream-блока на один и тот же адрес не делят пул: ключ включает
    // владельца (Group), иначе второй location получил бы чужое соединение.
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf_locations(
        &format!(
            "upstream a {{ server {}; keepalive 4; }}\nupstream b {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr, door.addr
        ),
        "location /a { fastcgi_pass a; }\nlocation /b { fastcgi_pass b; }",
    ))
    .await;
    assert!(ask(running.addr, &get("/a")).await.contains("200"));
    assert!(ask(running.addr, &get("/b")).await.contains("200"));
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert!(ask(running.addr, &get("/a")).await.contains("200"));
    assert!(ask(running.addr, &get("/b")).await.contains("200"));
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 4);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_head_post_and_chunked_requests_reuse_the_pool() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let post = ask(
        running.addr,
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: text/plain\r\nContent-Length: 4\r\n\r\nping",
    )
    .await;
    assert!(post.contains("200"), "{post}");
    assert!(post.contains("pool-ok"), "{post}");
    let chunked = ask(
        running.addr,
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nchunk!\r\n0\r\n\r\n",
    )
    .await;
    assert!(chunked.contains("200"), "{chunked}");
    assert!(chunked.contains("pool-ok"), "{chunked}");
    let head = ask(
        running.addr,
        "HEAD /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head.contains("200"), "{head}");
    assert!(!head.contains("pool-ok"), "{head}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(door.requests.load(Ordering::SeqCst), 3);

    let post_raw = door.raw(0);
    assert_eq!(fcgi_param_value(&post_raw, "REQUEST_METHOD"), "POST");
    assert_eq!(fcgi_param_value(&post_raw, "CONTENT_LENGTH"), "4");
    assert_eq!(fcgi_stdin(&post_raw), b"ping");
    let chunked_raw = door.raw(1);
    assert_eq!(fcgi_param_value(&chunked_raw, "REQUEST_METHOD"), "POST");
    assert_eq!(fcgi_param_value(&chunked_raw, "CONTENT_LENGTH"), "6");
    assert_eq!(fcgi_stdin(&chunked_raw), b"chunk!");
    let head_raw = door.raw(2);
    assert_eq!(fcgi_param_value(&head_raw, "REQUEST_METHOD"), "HEAD");
    assert_eq!(fcgi_param_value(&head_raw, "CONTENT_LENGTH"), "0");
    assert!(fcgi_stdin(&head_raw).is_empty());
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_cancellation_does_not_pollute_pool() {
    let accepted = Arc::new(AtomicU32::new(0));
    let requests_seen = Arc::new(AtomicU32::new(0));
    let closed = Arc::new(AtomicU32::new(0));
    let accepted_counter = Arc::clone(&accepted);
    let request_counter = Arc::clone(&requests_seen);
    let closed_counter = Arc::clone(&closed);
    let door = accept_loop(move |mut socket: TcpStream| {
        let index = accepted_counter.fetch_add(1, Ordering::SeqCst);
        let requests_seen = Arc::clone(&request_counter);
        let closed = Arc::clone(&closed_counter);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_none() {
                return;
            }
            requests_seen.fetch_add(1, Ordering::SeqCst);
            match index {
                // Отмена до первых байт ответа.
                0 => {}
                // Отмена посреди ответа: заголовок и часть тела уже ушли.
                1 => {
                    let partial = fcgi_record(
                        FCGI_STDOUT,
                        b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\npo",
                    )
                    .unwrap();
                    let _ = socket.write_all(&partial).await;
                }
                _ => {
                    let _ = socket.write_all(&fcgi_stdout(FCGI_PAGE)).await;
                }
            }
            // Держим сокет открытым, пока клиент не закроет его (idle или
            // отмена). Для index == 2 это позволяет вернуть conn в пул.
            let mut probe = [0u8; 1];
            if matches!(socket.read(&mut probe).await, Ok(0)) {
                closed.fetch_add(1, Ordering::SeqCst);
            }
        });
    })
    .await;
    let (app, group) = pooled_test_app(door.addr, 4);
    for phase in 0..2 {
        let (addr, server) = one_app_server(app.clone()).await;
        let mut client = TcpStream::connect(addr).await.unwrap();
        client.write_all(get("/app").as_bytes()).await.unwrap();
        let want = phase + 1;
        let deadline = Instant::now() + Duration::from_secs(2);
        while requests_seen.load(Ordering::SeqCst) < want {
            assert!(Instant::now() < deadline, "апстрим не получил запрос");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        // Дать mock-серверу дописать частичный ответ (для phase == 1).
        tokio::time::sleep(Duration::from_millis(80)).await;
        server.abort();
        let _ = server.await;
        drop(client);
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            let empty = group
                .fcgi_pool
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .is_empty();
            if empty && closed.load(Ordering::SeqCst) >= want {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "отменённый запрос оставил соединение в пуле"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
    // После двух отмен следующее обращение открывает новое соединение.
    let (response, _) = ask_forward(app.clone(), &get("/app")).await;
    assert!(response.contains("200"), "{response}");
    assert_eq!(response.matches("pool-ok").count(), 1, "{response}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 3);
    assert_eq!(
        group
            .fcgi_pool
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len(),
        1
    );
    door.stop().await;
}

// ---------------------------------------------------------------------------
// FCGI-03: fastcgi_pass_request_headers / fastcgi_pass_request_body
// ---------------------------------------------------------------------------

#[tokio::test]
async fn fastcgi_pass_request_headers_forwards_filtered_headers_and_explicit_overrides() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_param HTTP_X_KEEP server-value;\nfastcgi_param HTTP_EXPLICIT explicit-value;",
            door.addr
        ),
    ))
    .await;
    let request = concat!(
        "GET /app HTTP/1.1\r\n",
        "Host: t\r\n",
        "Connection: close, X-Hop\r\n",
        "Keep-Alive: timeout=5\r\n",
        "Proxy-Authorization: Basic cHJveHk=\r\n",
        "Proxy-Connection: keep-alive\r\n",
        "TE: trailers\r\n",
        "Trailer: X-Trailer\r\n",
        "Upgrade: websocket\r\n",
        "Authorization: Basic dXNlcjpwYXNz\r\n",
        "Cookie: first=1\r\n",
        "Cookie: second=2\r\n",
        "X-Forwarded-For: 203.0.113.7\r\n",
        "X-Keep: client-value\r\n",
        "X-Explicit: client-explicit\r\n",
        "X-Hop: nominated\r\n",
        "Content-Type: text/plain\r\n",
        "\r\n",
    );
    let response = ask(running.addr, request).await;
    assert!(response.contains("200"), "{response}");
    let raw = door.raw(0);
    let params = fcgi_params(&raw);
    assert_eq!(
        fcgi_param_value(&raw, "HTTP_AUTHORIZATION"),
        "Basic dXNlcjpwYXNz"
    );
    assert_eq!(fcgi_param_value(&raw, "HTTP_COOKIE"), "first=1; second=2");
    assert_eq!(
        fcgi_param_value(&raw, "HTTP_X_FORWARDED_FOR"),
        "203.0.113.7"
    );
    assert_eq!(fcgi_param_value(&raw, "HTTP_HOST"), "t");
    // Explicit fastcgi_param HTTP_* overrides the derived client value.
    assert_eq!(fcgi_param_value(&raw, "HTTP_X_KEEP"), "server-value");
    assert_eq!(fcgi_param_value(&raw, "HTTP_EXPLICIT"), "explicit-value");
    // Content-Type/Length are CGI variables, never HTTP_* copies.
    assert_eq!(fcgi_param_value(&raw, "CONTENT_TYPE"), "text/plain");
    assert_eq!(fcgi_param_value(&raw, "CONTENT_LENGTH"), "0");
    for absent in [
        "HTTP_CONNECTION",
        "HTTP_KEEP_ALIVE",
        "HTTP_PROXY_AUTHORIZATION",
        "HTTP_PROXY_CONNECTION",
        "HTTP_TE",
        "HTTP_TRAILER",
        "HTTP_UPGRADE",
        "HTTP_X_HOP",
        "HTTP_CONTENT_TYPE",
        "HTTP_CONTENT_LENGTH",
    ] {
        assert!(
            !params.iter().any(|(name, _)| name == absent),
            "{absent} must be stripped: {params:?}"
        );
    }
    let names: Vec<&str> = params.iter().map(|(name, _)| name.as_str()).collect();
    let mut unique = names.clone();
    unique.sort_unstable();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "duplicate params: {names:?}");
    assert_eq!(
        params
            .iter()
            .filter(|(name, _)| name == "HTTP_X_KEEP")
            .count(),
        1
    );
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_pass_request_headers_off_omits_all_derived_http_params() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "fastcgi_pass {};\nfastcgi_pass_request_headers off;\nfastcgi_param HTTP_EXPLICIT kept;",
            door.addr
        ),
    ))
    .await;
    let request = concat!(
        "GET /app HTTP/1.1\r\n",
        "Host: t\r\n",
        "Authorization: Basic c2VjcmV0\r\n",
        "Cookie: session=cookie-canary\r\n",
        "X-Keep: client-value\r\n",
        "Content-Type: text/plain\r\n",
        "Connection: close\r\n",
        "\r\n",
    );
    let response = ask(running.addr, request).await;
    assert!(response.contains("200"), "{response}");
    let raw = door.raw(0);
    let params = fcgi_params(&raw);
    let http_names: Vec<&str> = params
        .iter()
        .filter_map(|(name, _)| name.starts_with("HTTP_").then_some(name.as_str()))
        .collect();
    assert_eq!(
        http_names,
        vec!["HTTP_EXPLICIT"],
        "only an explicitly configured HTTP_* param may remain: {params:?}"
    );
    assert_eq!(fcgi_param_value(&raw, "HTTP_EXPLICIT"), "kept");
    // CONTENT_TYPE/CONTENT_LENGTH stay separate CGI parameters even off.
    assert_eq!(fcgi_param_value(&raw, "CONTENT_TYPE"), "text/plain");
    assert_eq!(fcgi_param_value(&raw, "CONTENT_LENGTH"), "0");
    assert!(!params.iter().any(|(_, value)| value == "cookie-canary"));
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_pass_request_headers_values_never_reach_trace_attributes() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let mut app = test_app(Kind::Fastcgi, vec![door.addr]);
    app.pass_request_headers = true;
    let request = concat!(
        "GET /app HTTP/1.1\r\n",
        "Host: t\r\n",
        "Authorization: Bearer canary-trace-token-123\r\n",
        "Cookie: session=canary-cookie-456\r\n",
        "Connection: close\r\n",
        "\r\n",
    );
    let (response, spans) = ask_forward(app, request).await;
    assert!(response.contains("200"), "{response}");
    let raw = door.raw(0);
    assert_eq!(
        fcgi_param_value(&raw, "HTTP_AUTHORIZATION"),
        "Bearer canary-trace-token-123"
    );
    assert_eq!(
        fcgi_param_value(&raw, "HTTP_COOKIE"),
        "session=canary-cookie-456"
    );
    assert_no_canary(&spans, &["canary-trace-token-123", "canary-cookie-456"]);
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_pass_request_body_off_sends_empty_body_and_keeps_the_pool_clean() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;\nfastcgi_pass_request_body off;",
    ))
    .await;

    // Declared Content-Length POST: the body is not forwarded.
    let post = ask(
        running.addr,
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: 11\r\n\r\nhello=world",
    )
    .await;
    assert!(post.contains("200"), "{post}");
    let raw = door.raw(0);
    assert_eq!(fcgi_param_value(&raw, "REQUEST_METHOD"), "POST");
    assert_eq!(fcgi_param_value(&raw, "CONTENT_LENGTH"), "0");
    assert_eq!(
        fcgi_param_value(&raw, "CONTENT_TYPE"),
        "application/x-www-form-urlencoded"
    );
    assert!(
        fcgi_stdin(&raw).is_empty(),
        "body off must not send FCGI_STDIN payload"
    );

    // Chunked POST with body off: the response must not wait for the client
    // body, and the body must not be forwarded either.
    let chunked = timeout(
        Duration::from_secs(5),
        ask(
            running.addr,
            "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n6\r\nchunk!\r\n0\r\n\r\n",
        ),
    )
    .await
    .expect("body-off chunked request must not hang");
    assert!(chunked.contains("200"), "{chunked}");
    let raw = door.raw(1);
    assert_eq!(fcgi_param_value(&raw, "REQUEST_METHOD"), "POST");
    assert_eq!(fcgi_param_value(&raw, "CONTENT_LENGTH"), "0");
    assert!(fcgi_stdin(&raw).is_empty());

    // Both requests and the following GET share the one pooled FastCGI
    // connection: dropping the unread client body did not poison the pool.
    let get_response = ask(running.addr, &get("/app")).await;
    assert!(get_response.contains("200"), "{get_response}");
    assert_eq!(get_response.matches("pool-ok").count(), 1, "{get_response}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(door.requests.load(Ordering::SeqCst), 3);
    running.stop().await;
    door.stop().await;
}

/// `fastcgi_pass_request_body off`: chunked-тело сверх `client_max_body_size`
/// даёт 413 до соединения с приложением (при объявленном Content-Length
/// лимит проверяется по заголовку ещё раньше).
#[tokio::test]
async fn fastcgi_pass_request_body_off_chunked_over_limit_is_413() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        "client_max_body_size 4;",
        &format!(
            "fastcgi_pass {};\nfastcgi_pass_request_body off;",
            door.addr
        ),
    ))
    .await;
    let response = ask(
        running.addr,
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabcde\r\n0\r\n\r\n",
    )
    .await;
    assert!(response.contains("413"), "{response}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    door.stop().await;
}

/// Входное тело FastCGI больше `client_body_buffer_size` вытесняется в
/// `client_body_temp_path`, затем целиком и побайтно уходит приложению;
/// временный файл удаляется.
#[tokio::test]
async fn fastcgi_request_body_spills_to_client_temp_and_replays_exact_bytes() {
    let dir = tempfile::tempdir().unwrap();
    let temp = dir.path().join("client-temp");
    let temp_text = temp.display().to_string().replace('\\', "/");
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "client_max_body_size 1m;\nclient_body_buffer_size 512;\nclient_body_temp_path \"{temp_text}\" 1 2;"
        ),
        &format!("fastcgi_pass {};", door.addr),
    ))
    .await;
    let body: Vec<u8> = (0..4096).map(|i| b'a' + (i % 26) as u8).collect();
    let (first, rest) = body.split_at(2048);
    let mut socket = TcpStream::connect(running.addr).await.unwrap();
    let mut head = format!(
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n",
        first.len()
    )
    .into_bytes();
    head.extend_from_slice(first);
    head.extend_from_slice(b"\r\n");
    socket.write_all(&head).await.unwrap();
    let started = Instant::now();
    while files_under(&temp).is_empty() {
        assert!(
            started.elapsed() < Duration::from_secs(4),
            "temp-файл входного тела не создан"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        0,
        "апстрим не должен подключаться до полного тела"
    );
    let mut tail = format!("{:x}\r\n", rest.len()).into_bytes();
    tail.extend_from_slice(rest);
    tail.extend_from_slice(b"\r\n0\r\n\r\n");
    socket.write_all(&tail).await.unwrap();
    let raw = timeout(
        Duration::from_secs(6),
        crate::http::read_response(&mut socket),
    )
    .await
    .expect("нет ответа после полного тела")
    .unwrap();
    let response = String::from_utf8_lossy(&raw);
    assert!(
        response.contains("200") && response.contains("pool-ok"),
        "{response}"
    );
    let request = door.raw(0);
    assert_eq!(
        fcgi_stdin(&request),
        body,
        "тело FCGI_STDIN искажено при spill/replay"
    );
    wait_temp_empty(&temp, "temp-файл входного тела не удалён после успеха").await;
    running.stop().await;
    door.stop().await;
}

/// Недоступный `client_body_temp_path` при вытеснении тела FastCGI даёт 500
/// до соединения с приложением и не оставляет файлов.
#[tokio::test]
async fn fastcgi_client_body_temp_unwritable_is_500_without_upstream() {
    let dir = tempfile::tempdir().unwrap();
    let blocked = dir.path().join("blocked");
    std::fs::write(&blocked, b"not a directory").unwrap();
    let temp_text = blocked.display().to_string().replace('\\', "/");
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "client_max_body_size 1m;\nclient_body_buffer_size 512;\nclient_body_temp_path \"{temp_text}\" 1 2;"
        ),
        &format!("fastcgi_pass {};", door.addr),
    ))
    .await;
    let body = "a".repeat(4096);
    let response = ask(
        running.addr,
        &format!(
            "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        ),
    )
    .await;
    assert!(response.contains("500"), "{response}");
    assert_eq!(door.accepts.load(Ordering::SeqCst), 0);
    assert!(blocked.is_file());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
    running.stop().await;
    door.stop().await;
}

// ---------------------------------------------------------------------------
// FCGI-02: fastcgi_intercept_errors
// ---------------------------------------------------------------------------

/// FastCGI mock for error-page tests: the CGI response status depends on the
/// request URI, so one mock serves 404/500/502/200/301/401/403 scenarios.
async fn intercept_door() -> Keeper {
    keepalive_door(|_n, raw| {
        let uri = fcgi_param_value(&raw, "REQUEST_URI");
        let page = match uri.as_str() {
            "/s404" | "/loc" => {
                "Status: 404 Not Found\r\nContent-Type: text/plain\r\nX-Leak: leak-404\r\n\r\nupstream-body-404"
            }
            "/s500" => "Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\nX-Leak: leak-500\r\n\r\nupstream-body-500",
            "/s502" => "Status: 502 Bad Gateway\r\nContent-Type: text/plain\r\nX-Leak: leak-502\r\n\r\nupstream-body-502",
            "/s301" => "Status: 301 Moved Permanently\r\nLocation: /moved\r\nX-Leak: leak-301\r\n\r\nupstream-body-301",
            "/s401" => "Status: 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"app\"\r\nX-Leak: leak-401\r\n\r\nupstream-body-401",
            "/s403" => "Status: 403 Forbidden\r\nX-Leak: leak-403\r\n\r\nupstream-body-403",
            _ => "Status: 200 OK\r\nContent-Type: text/plain\r\nX-Leak: leak-200\r\n\r\nupstream-body-200",
        };
        async move { fcgi_stdout(page) }
    })
    .await
}

#[tokio::test]
async fn fastcgi_intercept_errors_serves_matching_error_page_without_upstream_leak() {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("e401.html", "custom-401-page"),
        ("e404.html", "custom-404-page"),
        ("e500.html", "custom-500-page"),
        ("e502.html", "custom-502-page"),
        ("loc404.html", "custom-loc-404-page"),
    ] {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    let root = dir.path().to_string_lossy().replace('\\', "/");
    let door = intercept_door().await;
    let running = Running::boot(&conf_locations(
        &format!(
            "root {root};\nerror_page 401 /e401.html;\nerror_page 404 /e404.html;\nerror_page 500 /e500.html;\nerror_page 502 /e502.html;\nerror_page 403 /does-not-exist.html;"
        ),
        &format!(
            "location / {{ fastcgi_pass {}; fastcgi_intercept_errors on; }}\nlocation /dead {{ fastcgi_pass 127.0.0.1:0; fastcgi_intercept_errors on; }}\nlocation /loc {{ root {root}; error_page 404 /loc404.html; fastcgi_pass {}; fastcgi_intercept_errors on; }}",
            door.addr, door.addr
        ),
    ))
    .await;

    for (path, status, body) in [
        ("/s404", "404", "custom-404-page"),
        ("/s500", "500", "custom-500-page"),
        ("/s502", "502", "custom-502-page"),
    ] {
        let response = ask(running.addr, &get(path)).await;
        let lower = response.to_ascii_lowercase();
        assert!(
            response.starts_with(&format!("HTTP/1.1 {status}")),
            "{path}: {response}"
        );
        assert!(response.contains(body), "{path}: {response}");
        assert!(!response.contains("upstream-body"), "{path}: {response}");
        assert!(!lower.contains("x-leak"), "{path}: {response}");
        assert!(!lower.contains("leak-"), "{path}: {response}");
    }

    // Successful responses are never intercepted.
    let ok = ask(running.addr, &get("/s200")).await;
    assert!(ok.contains("upstream-body-200"), "{ok}");
    assert!(ok.to_ascii_lowercase().contains("x-leak: leak-200"), "{ok}");

    // 3xx without a matching error_page passes through unchanged (nginx's
    // ngx_http_upstream_intercept_errors returns NGX_DECLINED).
    let redirect = ask(running.addr, &get("/s301")).await;
    assert!(redirect.starts_with("HTTP/1.1 301"), "{redirect}");
    assert!(redirect.contains("upstream-body-301"), "{redirect}");
    assert!(
        redirect.to_ascii_lowercase().contains("location: /moved"),
        "{redirect}"
    );

    // 401 keeps only WWW-Authenticate from the upstream response (nginx
    // copies it to the error page) and drops every other header/body.
    let unauthorized = ask(running.addr, &get("/s401")).await;
    assert!(unauthorized.starts_with("HTTP/1.1 401"), "{unauthorized}");
    assert!(unauthorized.contains("custom-401-page"), "{unauthorized}");
    assert!(
        !unauthorized.contains("upstream-body-401"),
        "{unauthorized}"
    );
    assert!(
        !unauthorized.to_ascii_lowercase().contains("x-leak"),
        "{unauthorized}"
    );
    assert!(
        unauthorized
            .to_ascii_lowercase()
            .contains("www-authenticate: basic realm=\"app\""),
        "{unauthorized}"
    );

    // Matching error_page whose file is missing: existing error_response
    // falls back to the standard status response; no upstream body/headers.
    let forbidden = ask(running.addr, &get("/s403")).await;
    assert!(forbidden.starts_with("HTTP/1.1 403"), "{forbidden}");
    assert!(!forbidden.contains("upstream-body-403"), "{forbidden}");
    assert!(
        !forbidden.to_ascii_lowercase().contains("x-leak"),
        "{forbidden}"
    );

    // A location-level error_page replaces the server-level map and is
    // honoured for an app location too.
    let loc = ask(running.addr, &get("/loc")).await;
    assert!(loc.starts_with("HTTP/1.1 404"), "{loc}");
    assert!(loc.contains("custom-loc-404-page"), "{loc}");
    assert!(!loc.contains("custom-404-page"), "{loc}");
    assert!(!loc.contains("upstream-body-404"), "{loc}");

    // A 502 produced by the upstream layer itself (connect refused) is also
    // intercepted when an error_page 502 exists.
    let dead = ask(running.addr, &get("/dead")).await;
    assert!(dead.starts_with("HTTP/1.1 502"), "{dead}");
    assert!(dead.contains("custom-502-page"), "{dead}");

    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_intercept_errors_off_or_unmatched_passes_upstream_through() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("e404.html"), "custom-404-page").unwrap();
    std::fs::write(dir.path().join("e500.html"), "custom-500-page").unwrap();
    let root = dir.path().to_string_lossy().replace('\\', "/");
    let door = keepalive_door(|_n, _raw| async {
        fcgi_stdout(
            "Status: 404 Not Found\r\nContent-Type: text/plain\r\nX-Leak: leak-404\r\n\r\nupstream-body-404",
        )
    })
    .await;

    // Default off: error_page exists but the upstream response is untouched.
    let running = Running::boot(&conf_locations(
        &format!("root {root};\nerror_page 404 /e404.html;"),
        &format!("location / {{ fastcgi_pass {}; }}", door.addr),
    ))
    .await;
    let response = ask(running.addr, &get("/s404")).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    assert!(response.contains("upstream-body-404"), "{response}");
    assert!(!response.contains("custom-404-page"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("x-leak: leak-404"),
        "{response}"
    );
    running.stop().await;

    // On, but no error_page entry for the upstream status: nginx declines the
    // interception and passes the original response through.
    let running = Running::boot(&conf_locations(
        &format!("root {root};\nerror_page 500 /e500.html;"),
        &format!(
            "location / {{ fastcgi_pass {}; fastcgi_intercept_errors on; }}",
            door.addr
        ),
    ))
    .await;
    let response = ask(running.addr, &get("/s404")).await;
    assert!(response.starts_with("HTTP/1.1 404"), "{response}");
    assert!(response.contains("upstream-body-404"), "{response}");
    assert!(!response.contains("custom-500-page"), "{response}");
    assert!(
        response.to_ascii_lowercase().contains("x-leak: leak-404"),
        "{response}"
    );
    running.stop().await;
    door.stop().await;
}

// ---------------------------------------------------------------------------
// FCGI-02: fastcgi_next_upstream_tries / fastcgi_next_upstream_timeout
// ---------------------------------------------------------------------------

/// One-shot FastCGI responder for retry tests: reads one request and answers
/// 200 with `body`.
async fn ok_fcgi_door(body: &'static str) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                let page = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(&fcgi_stdout(&page)).await;
            }
        });
    })
    .await
}

/// FastCGI mock that reads the request, waits `delay`, then closes without
/// answering (a failing upstream attempt that consumes time).
async fn slow_fcgi_close_door(delay: Duration) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                tokio::time::sleep(delay).await;
            }
            drop(socket);
        });
    })
    .await
}

fn dead_loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

#[tokio::test]
async fn fastcgi_next_upstream_tries_limits_total_attempts() {
    let live = ok_fcgi_door("retry-ok").await;
    let dead = dead_loopback();

    // tries 1: only the first peer is attempted, no retry to the live one.
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {dead}; server {}; }}\nfastcgi_next_upstream error timeout;",
            live.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream_tries 1;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(!response.contains("retry-ok"), "{response}");
    running.stop().await;
    assert_eq!(
        live.accepts.load(Ordering::SeqCst),
        0,
        "tries 1 must not reach the second peer"
    );

    // tries 2: the second peer is attempted and its response wins.
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {dead}; server {}; }}\nfastcgi_next_upstream error timeout;",
            live.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream_tries 2;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("retry-ok"), "{response}");
    running.stop().await;
    assert_eq!(live.accepts.load(Ordering::SeqCst), 1);

    // tries 0 is the default/unlimited: the second peer is also tried.
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {dead}; server {}; }}\nfastcgi_next_upstream error timeout;",
            live.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("retry-ok"), "{response}");
    running.stop().await;
    assert_eq!(live.accepts.load(Ordering::SeqCst), 2);

    // fastcgi_next_upstream off still disables retries: the tries limit does
    // not re-enable a forbidden retry.
    let running = Running::boot(&conf(
        &format!("upstream u {{ server {dead}; server {}; }}", live.addr),
        "fastcgi_pass u;\nfastcgi_next_upstream off;\nfastcgi_next_upstream_tries 3;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(!response.contains("retry-ok"), "{response}");
    running.stop().await;
    assert_eq!(live.accepts.load(Ordering::SeqCst), 2);
    live.stop().await;
}

#[tokio::test]
async fn fastcgi_next_upstream_timeout_limits_the_retry_window() {
    let slow = slow_fcgi_close_door(Duration::from_millis(120)).await;
    let live = ok_fcgi_door("timeout-ok").await;

    // The first attempt fails after ~120ms; a 20ms retry window is already
    // exhausted, so the second peer must not be contacted.
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}\nfastcgi_next_upstream error timeout;",
            slow.addr, live.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream_timeout 20ms;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(!response.contains("timeout-ok"), "{response}");
    running.stop().await;
    assert_eq!(slow.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(
        live.accepts.load(Ordering::SeqCst),
        0,
        "expired next_upstream_timeout must stop retries"
    );

    // A generous window allows the retry after the same slow failure.
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}\nfastcgi_next_upstream error timeout;",
            slow.addr, live.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream_timeout 5s;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("timeout-ok"), "{response}");
    running.stop().await;
    assert_eq!(live.accepts.load(Ordering::SeqCst), 1);
    slow.stop().await;
    live.stop().await;
}

/// First connection answers one request and keeps the socket. On the next
/// request the server reads a byte and closes (the idle connection went stale
/// in the race with the next request). Later connections answer failover.
async fn stale_pool_door() -> (Door, Arc<AtomicU32>) {
    let next_conn = Arc::new(AtomicU32::new(0));
    let stale_hit = Arc::new(AtomicU32::new(0));
    let opened = Arc::clone(&next_conn);
    let saw = Arc::clone(&stale_hit);
    let door = accept_loop(move |mut socket: TcpStream| {
        let index = opened.fetch_add(1, Ordering::SeqCst);
        let saw = Arc::clone(&saw);
        tokio::spawn(async move {
            if index == 0 {
                if read_fcgi_request(&mut socket).await.is_some() {
                    let _ = socket.write_all(&fcgi_stdout(FCGI_PAGE)).await;
                }
                let mut probe = [0u8; 1];
                if matches!(socket.read(&mut probe).await, Ok(n) if n > 0) {
                    saw.fetch_add(1, Ordering::SeqCst);
                }
            } else if read_fcgi_request(&mut socket).await.is_some() {
                let _ = socket.write_all(&fcgi_stdout(FCGI_FAILOVER)).await;
            }
        });
    })
    .await;
    (door, stale_hit)
}

#[tokio::test]
async fn fastcgi_next_upstream_tries_caps_the_pooled_stale_retry() {
    // tries 1: the stale pooled connection was the one allowed try, so the
    // fresh-connection retry must not happen and no second TCP connection is
    // opened.
    let (door, stale_hit) = stale_pool_door().await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream_tries 1;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("200"), "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.starts_with("HTTP/1.1 502"), "{second}");
    assert!(!second.contains("failover-ok"), "{second}");
    assert_eq!(stale_hit.load(Ordering::SeqCst), 1);
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        1,
        "tries 1 must not bypass the limit through the stale retry"
    );
    running.stop().await;
    door.stop().await;

    // tries 2: exactly one stale retry on a fresh connection is allowed.
    let (door, stale_hit) = stale_pool_door().await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream_tries 2;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("200"), "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    assert!(second.contains("failover-ok"), "{second}");
    assert_eq!(stale_hit.load(Ordering::SeqCst), 1);
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.stop().await;
}

// ---------------------------------------------------------------------------
// APPS-01: SCGI/uWSGI intercept_errors (FCGI-02 semantics).
// ---------------------------------------------------------------------------

async fn adapter_intercept_door(kind: Kind) -> Door {
    adapter_door(kind, |record| {
        let uri = record.param("REQUEST_URI");
        let page = match uri.as_str() {
            "/s404" | "/loc" => {
                "Status: 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nX-Leak: leak-404\r\n\r\nupstream-body-404"
            }
            "/s500" => "Status: 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nX-Leak: leak-500\r\n\r\nupstream-body-500",
            "/s502" => "Status: 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nX-Leak: leak-502\r\n\r\nupstream-body-502",
            "/s301" => "Status: 301 Moved Permanently\r\nLocation: /moved\r\nContent-Length: 17\r\nX-Leak: leak-301\r\n\r\nupstream-body-301",
            "/s401" => "Status: 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"app\"\r\nContent-Length: 17\r\nX-Leak: leak-401\r\n\r\nupstream-body-401",
            "/s403" => "Status: 403 Forbidden\r\nContent-Length: 17\r\nX-Leak: leak-403\r\n\r\nupstream-body-403",
            _ => "Status: 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nX-Leak: leak-200\r\n\r\nupstream-body-200",
        };
        page.as_bytes().to_vec()
    })
    .await
}

#[tokio::test]
async fn scgi_uwsgi_intercept_errors_serve_matching_error_page_without_upstream_leak() {
    let dir = tempfile::tempdir().unwrap();
    for (name, content) in [
        ("e401.html", "custom-401-page"),
        ("e404.html", "custom-404-page"),
        ("e500.html", "custom-500-page"),
        ("e502.html", "custom-502-page"),
        ("loc404.html", "custom-loc-404-page"),
    ] {
        std::fs::write(dir.path().join(name), content).unwrap();
    }
    let root = dir.path().to_string_lossy().replace('\\', "/");
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = adapter_intercept_door(kind).await;
        let running = Running::boot(&conf_locations(
            &format!(
                "root {root};\nerror_page 401 /e401.html;\nerror_page 404 /e404.html;\nerror_page 500 /e500.html;\nerror_page 502 /e502.html;\nerror_page 403 /does-not-exist.html;"
            ),
            &format!(
                "location / {{ {pass} {}; {family}_intercept_errors on; }}\nlocation /dead {{ {pass} 127.0.0.1:0; {family}_intercept_errors on; }}\nlocation /loc {{ root {root}; error_page 404 /loc404.html; {pass} {}; {family}_intercept_errors on; }}",
                door.addr, door.addr
            ),
        ))
        .await;

        for (path, status, body) in [
            ("/s404", "404", "custom-404-page"),
            ("/s500", "500", "custom-500-page"),
            ("/s502", "502", "custom-502-page"),
        ] {
            let response = ask(running.addr, &get(path)).await;
            let lower = response.to_ascii_lowercase();
            assert!(
                response.starts_with(&format!("HTTP/1.1 {status}")),
                "{family} {path}: {response}\naccepts={} hits={} record={:?}",
                door.accepts.load(Ordering::SeqCst),
                hit_count(&door),
                door.hits.lock().unwrap_or_else(|err| err.into_inner())
            );
            assert!(response.contains(body), "{family} {path}: {response}");
            assert!(
                !response.contains("upstream-body"),
                "{family} {path}: {response}"
            );
            assert!(!lower.contains("x-leak"), "{family} {path}: {response}");
            assert!(!lower.contains("leak-"), "{family} {path}: {response}");
        }

        // Successful responses are never intercepted.
        let ok = ask(running.addr, &get("/s200")).await;
        assert!(ok.contains("upstream-body-200"), "{family}: {ok}");
        assert!(
            ok.to_ascii_lowercase().contains("x-leak: leak-200"),
            "{family}: {ok}"
        );

        // 3xx without a matching error_page passes through unchanged.
        let redirect = ask(running.addr, &get("/s301")).await;
        assert!(redirect.starts_with("HTTP/1.1 301"), "{family}: {redirect}");
        assert!(
            redirect.contains("upstream-body-301"),
            "{family}: {redirect}"
        );
        assert!(
            redirect.to_ascii_lowercase().contains("location: /moved"),
            "{family}: {redirect}"
        );

        // 401 keeps only WWW-Authenticate from the upstream response.
        let unauthorized = ask(running.addr, &get("/s401")).await;
        assert!(
            unauthorized.starts_with("HTTP/1.1 401"),
            "{family}: {unauthorized}"
        );
        assert!(
            unauthorized.contains("custom-401-page"),
            "{family}: {unauthorized}"
        );
        assert!(
            !unauthorized.contains("upstream-body-401"),
            "{family}: {unauthorized}"
        );
        assert!(
            !unauthorized.to_ascii_lowercase().contains("x-leak"),
            "{family}: {unauthorized}"
        );
        assert!(
            unauthorized
                .to_ascii_lowercase()
                .contains("www-authenticate: basic realm=\"app\""),
            "{family}: {unauthorized}"
        );

        // Matching error_page whose file is missing falls back to the
        // standard status response without leaking the upstream response.
        let forbidden = ask(running.addr, &get("/s403")).await;
        assert!(
            forbidden.starts_with("HTTP/1.1 403"),
            "{family}: {forbidden}"
        );
        assert!(
            !forbidden.contains("upstream-body-403"),
            "{family}: {forbidden}"
        );
        assert!(
            !forbidden.to_ascii_lowercase().contains("x-leak"),
            "{family}: {forbidden}"
        );

        // A location-level error_page replaces the inherited map.
        let loc = ask(running.addr, &get("/loc")).await;
        assert!(loc.starts_with("HTTP/1.1 404"), "{family}: {loc}");
        assert!(loc.contains("custom-loc-404-page"), "{family}: {loc}");
        assert!(!loc.contains("custom-404-page"), "{family}: {loc}");
        assert!(!loc.contains("upstream-body-404"), "{family}: {loc}");

        // A 502 produced by the app layer itself (connection refused) is also
        // intercepted when error_page 502 exists.
        let dead = ask(running.addr, &get("/dead")).await;
        assert!(dead.starts_with("HTTP/1.1 502"), "{family}: {dead}");
        assert!(dead.contains("custom-502-page"), "{family}: {dead}");
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_intercept_errors_off_or_unmatched_passes_upstream_through() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("e404.html"), "custom-404-page").unwrap();
    std::fs::write(dir.path().join("e500.html"), "custom-500-page").unwrap();
    let root = dir.path().to_string_lossy().replace('\\', "/");
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = adapter_door(kind, |_record| {
            b"Status: 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 17\r\nX-Leak: leak-404\r\n\r\nupstream-body-404"
                .to_vec()
        })
        .await;

        // Default off: error_page exists but the app response is untouched.
        let running = Running::boot(&conf_locations(
            &format!("root {root};\nerror_page 404 /e404.html;"),
            &format!("location / {{ {pass} {}; }}", door.addr),
        ))
        .await;
        let response = ask(running.addr, &get("/s404")).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{family}: {response}");
        assert!(
            response.contains("upstream-body-404"),
            "{family}: {response}"
        );
        assert!(
            !response.contains("custom-404-page"),
            "{family}: {response}"
        );
        assert!(
            response.to_ascii_lowercase().contains("x-leak: leak-404"),
            "{family}: {response}"
        );
        running.stop().await;

        // On, but no error_page entry for the upstream status: nginx declines
        // interception and passes the original response through.
        let running = Running::boot(&conf_locations(
            &format!("root {root};\nerror_page 500 /e500.html;"),
            &format!(
                "location / {{ {pass} {}; {family}_intercept_errors on; }}",
                door.addr
            ),
        ))
        .await;
        let response = ask(running.addr, &get("/s404")).await;
        assert!(response.starts_with("HTTP/1.1 404"), "{family}: {response}");
        assert!(
            response.contains("upstream-body-404"),
            "{family}: {response}"
        );
        assert!(
            !response.contains("custom-500-page"),
            "{family}: {response}"
        );
        assert!(
            response.to_ascii_lowercase().contains("x-leak: leak-404"),
            "{family}: {response}"
        );
        running.stop().await;
        door.stop().await;
    }
}

// ---------------------------------------------------------------------------
// APPS-01: SCGI/uWSGI next_upstream budget (FCGI-02 semantics).
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scgi_uwsgi_next_upstream_tries_limit_total_attempts() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let live = ok_adapter_door(kind, "retry-ok").await;
        let dead = dead_loopback();

        // tries 1: only the first peer is attempted, no retry to the live one.
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {dead}; server {}; }}\n{family}_next_upstream error timeout;",
                live.addr
            ),
            &format!("{pass} u;\n{family}_next_upstream_tries 1;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{family}: {response}");
        assert!(!response.contains("retry-ok"), "{family}: {response}");
        running.stop().await;
        assert_eq!(live.accepts.load(Ordering::SeqCst), 0, "{family}");

        // tries 2: the second peer is attempted and its response wins.
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {dead}; server {}; }}\n{family}_next_upstream error timeout;",
                live.addr
            ),
            &format!("{pass} u;\n{family}_next_upstream_tries 2;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{family}: {response}");
        assert!(response.contains("retry-ok"), "{family}: {response}");
        running.stop().await;
        assert_eq!(live.accepts.load(Ordering::SeqCst), 1, "{family}");

        // tries 0 is the default/unlimited: the second peer is also tried.
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {dead}; server {}; }}\n{family}_next_upstream error timeout;",
                live.addr
            ),
            &format!("{pass} u;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{family}: {response}");
        assert!(response.contains("retry-ok"), "{family}: {response}");
        running.stop().await;
        assert_eq!(live.accepts.load(Ordering::SeqCst), 2, "{family}");

        // <family>_next_upstream off still disables retries: the tries limit
        // does not re-enable a forbidden retry.
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {dead}; server {}; }}", live.addr),
            &format!("{pass} u;\n{family}_next_upstream off;\n{family}_next_upstream_tries 3;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{family}: {response}");
        assert!(!response.contains("retry-ok"), "{family}: {response}");
        running.stop().await;
        assert_eq!(live.accepts.load(Ordering::SeqCst), 2, "{family}");
        live.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_next_upstream_timeout_limits_the_retry_window() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let slow = slow_adapter_close_door(kind, Duration::from_millis(120)).await;
        let live = ok_adapter_door(kind, "timeout-ok").await;

        // First attempt fails after ~120ms; a 20ms retry window is already
        // exhausted, so the second peer must not be contacted.
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}\n{family}_next_upstream error timeout;",
                slow.addr, live.addr
            ),
            &format!("{pass} u;\n{family}_next_upstream_timeout 20ms;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{family}: {response}");
        assert!(!response.contains("timeout-ok"), "{family}: {response}");
        running.stop().await;
        assert_eq!(slow.accepts.load(Ordering::SeqCst), 1, "{family}");
        assert_eq!(live.accepts.load(Ordering::SeqCst), 0, "{family}");

        // A generous window allows the retry after the same slow failure.
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}\n{family}_next_upstream error timeout;",
                slow.addr, live.addr
            ),
            &format!("{pass} u;\n{family}_next_upstream_timeout 5s;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{family}: {response}");
        assert!(response.contains("timeout-ok"), "{family}: {response}");
        running.stop().await;
        assert_eq!(live.accepts.load(Ordering::SeqCst), 1, "{family}");
        slow.stop().await;
        live.stop().await;
    }
}

// ---------------------------------------------------------------------------
// APPS-01: SCGI/uWSGI have no keepalive semantics, even with upstream
// `keepalive N` (nginx docs: "do not have a notion of keepalive connections").
// ---------------------------------------------------------------------------

#[tokio::test]
async fn scgi_uwsgi_close_after_each_response_even_with_upstream_keepalive() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = adapter_door(kind, |_record| adapter_http("200 OK", "pool-ok")).await;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 4; }}", door.addr),
            &format!("{pass} u;"),
        ))
        .await;
        for attempt in 0..3 {
            let response = ask(running.addr, &get("/app")).await;
            assert!(
                response.starts_with("HTTP/1.1 200"),
                "{family} request {attempt}: {response}"
            );
            assert!(
                response.contains("pool-ok"),
                "{family} request {attempt}: {response}"
            );
        }
        assert_eq!(
            door.accepts.load(Ordering::SeqCst),
            3,
            "{family}: every request must open a new connection (no protocol framing for EOF-delimited response)"
        );
        assert_eq!(
            hit_count(&door),
            3,
            "{family}: three decoded requests, none reused on one connection"
        );
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_incomplete_response_is_502_and_next_request_uses_new_connection() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let hits = Arc::new(Mutex::new(Vec::new()));
        let seen_hits = Arc::clone(&hits);
        let mut door = accept_loop(move |mut socket: TcpStream| {
            let hits = Arc::clone(&seen_hits);
            tokio::spawn(async move {
                let Some(record) = read_adapter_request(kind, &mut socket).await else {
                    return;
                };
                push_hit(&hits, record.dump());
                if record.param("REQUEST_URI") == "/broken" {
                    // Complete head, but body shorter than Content-Length:
                    // the connection closes before the response is complete.
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\n\r\nabc",
                        )
                        .await;
                } else {
                    let _ = socket.write_all(&adapter_http("200 OK", "next-ok")).await;
                }
            });
        })
        .await;
        door.hits = hits;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 4; }}", door.addr),
            &format!("{pass} u;"),
        ))
        .await;
        let broken = ask(running.addr, &get("/broken")).await;
        assert!(
            broken.starts_with("HTTP/1.1 502"),
            "{family}: incomplete response must be a 502: {broken}"
        );
        assert_eq!(door.accepts.load(Ordering::SeqCst), 1, "{family}");
        let next = ask(running.addr, &get("/app")).await;
        assert!(next.starts_with("HTTP/1.1 200"), "{family}: {next}");
        assert!(next.contains("next-ok"), "{family}: {next}");
        assert_eq!(
            door.accepts.load(Ordering::SeqCst),
            2,
            "{family}: the incomplete connection must not be reused"
        );
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn scgi_uwsgi_read_timeout_is_504() {
    for (_kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let door = stall_door().await;
        let running = Running::boot(&conf(
            "",
            &format!("{pass} {};\n{family}_read_timeout 1s;", door.addr),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 504"),
            "{family}: read timeout must be 504: {response}"
        );
        assert_eq!(door.accepts.load(Ordering::SeqCst), 1, "{family}");
        running.stop().await;
        door.stop().await;
    }
}

#[tokio::test]
async fn fastcgi_keepalive_requests_closes_after_the_limit() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_requests 2; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(response.matches("pool-ok").count(), 1, "{response}");
    }
    running.stop().await;
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 3);
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_keepalive_time_limits_connection_lifetime() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_time 150ms; keepalive_timeout 30s; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.contains("200"), "{response}");
    assert_eq!(
        door.accepts.load(Ordering::SeqCst),
        2,
        "connection reached keepalive_time and must be replaced"
    );
    assert_eq!(door.requests.load(Ordering::SeqCst), 3);
    running.stop().await;
    door.stop().await;
}

#[tokio::test]
async fn fastcgi_keepalive_time_zero_closes_after_each_request() {
    let door = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; keepalive 4; keepalive_time 0; keepalive_timeout 30s; }}\nfastcgi_keep_conn on;",
            door.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("200"), "{response}");
    }
    running.stop().await;
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    door.stop().await;
}

/// FastCGI-заглушка с переключаемой исправностью: при `healthy` отвечает
/// `page`, иначе читает запрос и закрывает соединение без ответа.
async fn switchable_fcgi_door(healthy: Arc<AtomicBool>, page: &'static str) -> Door {
    accept_loop(move |mut socket: TcpStream| {
        let healthy = Arc::clone(&healthy);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() && healthy.load(Ordering::SeqCst) {
                let _ = socket.write_all(&fcgi_stdout(page)).await;
            }
        });
    })
    .await
}

#[tokio::test]
async fn fastcgi_passive_health_marks_failure_ejects_and_recovers() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_fcgi_door(Arc::clone(&healthy), FCGI_PAGE).await;
    let good = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_FAILOVER) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {} max_fails=1 fail_timeout=250ms; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("failover-ok"), "{first}");
    assert!(!first.contains("pool-ok"), "{first}");
    assert_eq!(bad.accepts.load(Ordering::SeqCst), 1);
    assert_eq!(good.requests.load(Ordering::SeqCst), 1);
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("failover-ok"), "{second}");
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        1,
        "failed FCGI peer must be skipped for fail_timeout"
    );
    assert_eq!(good.requests.load(Ordering::SeqCst), 2);

    healthy.store(true, Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(350)).await;
    let third = ask(running.addr, &get("/app")).await;
    assert!(third.contains("pool-ok"), "{third}");
    assert!(!third.contains("failover-ok"), "{third}");
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        2,
        "after fail_timeout the peer is probed again"
    );
    assert_eq!(good.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn fastcgi_max_fails_zero_disables_ejection() {
    let healthy = Arc::new(AtomicBool::new(false));
    let bad = switchable_fcgi_door(healthy, FCGI_PAGE).await;
    let good = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_FAILOVER) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {} max_fails=0; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..3 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.contains("failover-ok"), "{response}");
    }
    assert_eq!(
        bad.accepts.load(Ordering::SeqCst),
        3,
        "max_fails=0 must disable failure accounting"
    );
    assert_eq!(good.requests.load(Ordering::SeqCst), 3);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn fastcgi_stale_pooled_retry_is_not_a_peer_failure() {
    let opened = Arc::new(AtomicU32::new(0));
    let counter = Arc::clone(&opened);
    let a = accept_loop(move |mut socket: TcpStream| {
        let index = counter.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                if index == 0 {
                    let _ = socket.write_all(&fcgi_stdout(FCGI_PAGE)).await;
                    // Соединение лежит в пуле; следующий запрос закрываем без
                    // ответа, чтобы сработал прозрачный stale-retry.
                    let mut probe = [0u8; 1];
                    let _ = socket.read(&mut probe).await;
                } else {
                    let _ = socket.write_all(&fcgi_stdout(FCGI_FAILOVER)).await;
                }
            }
        });
    })
    .await;
    let b = keepalive_door(|_n, _raw| async { fcgi_stdout(FCGI_PAGE) }).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {} max_fails=1 fail_timeout=60s; server {}; keepalive 4; }}\nfastcgi_keep_conn on;",
            a.addr, b.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let first = ask(running.addr, &get("/app")).await;
    assert!(first.contains("pool-ok"), "{first}");
    let second = ask(running.addr, &get("/app")).await;
    assert!(second.contains("failover-ok"), "{second}");
    let third = ask(running.addr, &get("/app")).await;
    assert!(third.contains("failover-ok"), "{third}");
    assert!(
        !third.contains("pool-ok"),
        "stale pooled retry must not eject peer a: {third}"
    );
    assert_eq!(
        a.accepts.load(Ordering::SeqCst),
        3,
        "peer a must stay available after the stale retry"
    );
    assert_eq!(
        b.requests.load(Ordering::SeqCst),
        0,
        "backup healthy peer b must not be selected"
    );
    running.stop().await;
    a.stop().await;
    b.stop().await;
}

// ---------------------------------------------------------------------------
// DNS-03-R: FastCGI upstream group with `server hostname:port ... resolve`
// ---------------------------------------------------------------------------

struct AppDnsState {
    a: Vec<Ipv4Addr>,
    ttl: u32,
    queries: u32,
    qtypes: Vec<u16>,
}

struct AppFakeDns {
    addr: SocketAddr,
    state: Arc<Mutex<AppDnsState>>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl AppFakeDns {
    async fn start(a: &[&str], ttl: u32) -> Self {
        let socket = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let addr = socket.local_addr().unwrap();
        let state = Arc::new(Mutex::new(AppDnsState {
            a: a.iter().map(|text| text.parse().unwrap()).collect(),
            ttl,
            queries: 0,
            qtypes: Vec::new(),
        }));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let task_state = Arc::clone(&state);
        let task = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            loop {
                let received = tokio::select! {
                    () = stop.cancelled() => break,
                    result = socket.recv_from(&mut buffer) => result,
                };
                let Ok((len, peer)) = received else {
                    break;
                };
                let reply = {
                    let mut inner = task_state.lock().unwrap_or_else(|err| err.into_inner());
                    inner.queries += 1;
                    let Some((question_end, qtype)) = app_dns_question(&buffer[..len]) else {
                        continue;
                    };
                    inner.qtypes.push(qtype);
                    let mut reply = Vec::new();
                    reply.extend_from_slice(&buffer[..2]);
                    reply.extend_from_slice(&0x8180u16.to_be_bytes());
                    reply.extend_from_slice(&1u16.to_be_bytes());
                    let answers: &[Ipv4Addr] = if qtype == 1 { &inner.a } else { &[] };
                    reply.extend_from_slice(&(answers.len() as u16).to_be_bytes());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                    reply.extend_from_slice(&0u16.to_be_bytes());
                    reply.extend_from_slice(&buffer[12..question_end]);
                    for ip in answers {
                        reply.push(0xC0);
                        reply.push(0x0C);
                        reply.extend_from_slice(&1u16.to_be_bytes()); // A
                        reply.extend_from_slice(&1u16.to_be_bytes()); // IN
                        reply.extend_from_slice(&inner.ttl.to_be_bytes());
                        reply.extend_from_slice(&4u16.to_be_bytes());
                        reply.extend_from_slice(&ip.octets());
                    }
                    reply
                };
                let _ = socket.send_to(&reply, peer).await;
            }
        });
        Self {
            addr,
            state,
            shutdown,
            task,
        }
    }

    fn set_a(&self, a: &[&str]) {
        let mut inner = self.state.lock().unwrap_or_else(|err| err.into_inner());
        inner.a = a.iter().map(|text| text.parse().unwrap()).collect();
    }

    fn queries(&self) -> u32 {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .queries
    }

    fn qtypes(&self) -> Vec<u16> {
        self.state
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .qtypes
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

fn app_dns_question(packet: &[u8]) -> Option<(usize, u16)> {
    if packet.len() < 12 {
        return None;
    }
    let mut pos = 12usize;
    loop {
        let len = usize::from(*packet.get(pos)?);
        if len == 0 {
            pos += 1;
            break;
        }
        if len & 0xC0 == 0xC0 {
            pos += 2;
            break;
        }
        pos += 1 + len;
    }
    let qtype = u16::from_be_bytes([*packet.get(pos)?, *packet.get(pos + 1)?]);
    Some((pos + 4, qtype))
}

async fn bind_pair_listeners() -> (TcpListener, TcpListener) {
    for _ in 0..100 {
        let first = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = first.local_addr().unwrap().port();
        if let Ok(second) = TcpListener::bind(("127.0.0.2", port)).await {
            return (first, second);
        }
    }
    panic!("could not bind one port on both 127.0.0.1 and 127.0.0.2");
}

async fn fcgi_door_on(listener: TcpListener, body: &'static str) -> Door {
    accept_loop_on(listener, move |mut socket: TcpStream| {
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                let page = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = socket.write_all(&fcgi_stdout(&page)).await;
            }
        });
    })
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fastcgi_upstream_server_resolve_follows_dns_ttl() {
    let (first, second) = bind_pair_listeners().await;
    let one = fcgi_door_on(first, "one").await;
    let two = fcgi_door_on(second, "two").await;
    let port = one.addr.port();
    let dns = AppFakeDns::start(&["127.0.0.1"], 1).await;
    let config = conf(
        &format!(
            "upstream php {{ resolver 127.0.0.1:{} ipv6=off; server php.test:{port} resolve; }}",
            dns.addr.port()
        ),
        "fastcgi_pass php;",
    );
    let running = Running::boot(&config).await;

    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("one"), "{response}");
    let queries_before = dns.queries();
    assert_eq!(queries_before, 1);
    assert_eq!(dns.qtypes(), vec![1u16]);

    dns.set_a(&["127.0.0.2"]);
    let cached = ask(running.addr, &get("/app")).await;
    assert!(cached.contains("one"), "TTL has not expired yet: {cached}");
    assert_eq!(dns.queries(), queries_before);

    tokio::time::sleep(Duration::from_millis(1300)).await;
    let refreshed = ask(running.addr, &get("/app")).await;
    assert!(
        refreshed.starts_with("HTTP/1.1 200") && refreshed.contains("two"),
        "after TTL expiry FastCGI uses the new resolved address: {refreshed}"
    );
    assert!(dns.queries() > queries_before);

    running.stop().await;
    one.stop().await;
    two.stop().await;
    dns.stop().await;
}

// ---------------------------------------------------------------------------
// P2 PHP/FastCGI: `fastcgi_next_upstream invalid_header` and the Unix-socket
// keepalive pool.
// ---------------------------------------------------------------------------

/// One-shot FastCGI door that always writes the bytes returned by `reply`
/// (after reading the request), then closes.
async fn raw_fcgi_door(reply: impl Fn() -> Vec<u8> + Send + Sync + 'static) -> Door {
    let reply = Arc::new(reply);
    accept_loop(move |mut socket: TcpStream| {
        let reply = Arc::clone(&reply);
        tokio::spawn(async move {
            if read_fcgi_request(&mut socket).await.is_some() {
                let _ = socket.write_all(&reply()).await;
            }
        });
    })
    .await
}

/// TCP upstream pair `[bad, healthy]`; invalid_header must retry only when
/// configured and the malformed header must be classified separately from a
/// plain `error`.
#[tokio::test]
async fn fastcgi_next_upstream_invalid_header_retries_malformed_cgi_headers() {
    for bad_head in [
        "BadHeaderNoColon\r\n\r\n",
        "HTTP/1.1 not-a-code\r\nContent-Length: 0\r\n\r\n",
        "Status: nope\r\n\r\n",
    ] {
        let bad = raw_fcgi_door(move || fcgi_stdout(bad_head)).await;
        let good = ok_fcgi_door("invalid-header-ok").await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                bad.addr, good.addr
            ),
            "fastcgi_pass u;\nfastcgi_next_upstream invalid_header;",
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "{bad_head:?}: {response}"
        );
        assert!(
            response.contains("invalid-header-ok"),
            "{bad_head:?}: {response}"
        );
        assert_eq!(bad.accepts.load(Ordering::SeqCst), 1, "{bad_head:?}");
        assert_eq!(good.accepts.load(Ordering::SeqCst), 1, "{bad_head:?}");
        running.stop().await;
        bad.stop().await;
        good.stop().await;
    }
}

#[tokio::test]
async fn fastcgi_next_upstream_invalid_header_default_off_separate_and_bounded() {
    // Default next_upstream (error timeout) has invalid_header off: the first
    // 502 is final and the healthy peer is never contacted.
    let bad = raw_fcgi_door(|| fcgi_stdout("BadHeaderNoColon\r\n\r\n")).await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    bad.stop().await;
    good.stop().await;

    // `error` alone does not enable invalid_header retries.
    let bad = raw_fcgi_door(|| fcgi_stdout("BadHeaderNoColon\r\n\r\n")).await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream error;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    bad.stop().await;
    good.stop().await;

    // next_upstream_tries 1 leaves no budget for the retry.
    let bad = raw_fcgi_door(|| fcgi_stdout("BadHeaderNoColon\r\n\r\n")).await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream invalid_header;\nfastcgi_next_upstream_tries 1;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    bad.stop().await;
    good.stop().await;

    // A request with a body was already sent upstream: nginx requires
    // `non_idempotent` in addition to invalid_header before retrying it.
    let post =
        "POST /app HTTP/1.1\r\nHost: t\r\nConnection: close\r\nContent-Length: 4\r\n\r\nping";
    let bad = raw_fcgi_door(|| fcgi_stdout("BadHeaderNoColon\r\n\r\n")).await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream invalid_header;",
    ))
    .await;
    let response = ask(running.addr, post).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    bad.stop().await;
    good.stop().await;

    let bad = raw_fcgi_door(|| fcgi_stdout("BadHeaderNoColon\r\n\r\n")).await;
    let good = ok_fcgi_door("post-invalid-header-ok").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream invalid_header non_idempotent;",
    ))
    .await;
    let response = ask(running.addr, post).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("post-invalid-header-ok"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn fastcgi_invalid_header_stops_once_cgi_headers_were_accepted() {
    // Valid CGI head + partial body, then EOF before FCGI_END_REQUEST: the
    // response has started, so even every retry flag must not reach peer 2.
    let broken = raw_fcgi_door(|| {
        fcgi_record(
            FCGI_STDOUT,
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nab",
        )
        .unwrap()
    })
    .await;
    let good = ok_fcgi_door("after-headers").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            broken.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream invalid_header error timeout non_idempotent;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert!(!response.contains("after-headers"), "{response}");
    assert_eq!(
        good.accepts.load(Ordering::SeqCst),
        0,
        "accepted CGI headers commit the attempt"
    );
    running.stop().await;
    broken.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn fastcgi_invalid_header_classifies_malformed_records_before_headers() {
    for case in 0..4 {
        // Bad record version, zero-length STDOUT before the header is done,
        // END_REQUEST before any header, and an oversized header block:
        // nginx classifies all of these as invalid_header.
        let bad = raw_fcgi_door(move || match case {
            0 => {
                let mut out = fcgi_stdout(FCGI_PAGE);
                out[0] = 2;
                out
            }
            1 => fcgi_record(FCGI_STDOUT, &[]).unwrap(),
            2 => fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap(),
            _ => {
                let mut out = fcgi_record(FCGI_STDOUT, &vec![b'a'; 60_000]).unwrap();
                out.extend(fcgi_record(FCGI_STDOUT, &vec![b'a'; 10_000]).unwrap());
                out.extend(fcgi_record(FCGI_END, &[0, 0, 0, 0, 0, 0, 0, 0]).unwrap());
                out
            }
        })
        .await;
        let good = ok_fcgi_door("record-invalid-ok").await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                bad.addr, good.addr
            ),
            "fastcgi_pass u;\nfastcgi_next_upstream invalid_header;",
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(
            response.starts_with("HTTP/1.1 200"),
            "case {case}: {response}"
        );
        assert!(
            response.contains("record-invalid-ok"),
            "case {case}: {response}"
        );
        assert_eq!(good.accepts.load(Ordering::SeqCst), 1, "case {case}");
        running.stop().await;
        bad.stop().await;
        good.stop().await;
    }

    // The same bad record version with only `error`: no retry.
    let bad = raw_fcgi_door(|| {
        let mut out = fcgi_stdout(FCGI_PAGE);
        out[0] = 2;
        out
    })
    .await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            bad.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream error;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    bad.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn fastcgi_eof_before_any_header_is_error_not_invalid_header() {
    // Peer accepts the request and closes without writing a byte: nginx
    // reports FT_ERROR here, so invalid_header alone must not retry.
    let dropped = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_fcgi_request(&mut socket).await;
            drop(socket);
        });
    })
    .await;
    let good = ok_fcgi_door("must-not-see").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            dropped.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream invalid_header;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 502"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 0);
    running.stop().await;
    dropped.stop().await;
    good.stop().await;

    // With `error` configured the same EOF is retried on the healthy peer.
    let dropped = accept_loop(|mut socket: TcpStream| {
        tokio::spawn(async move {
            let _ = read_fcgi_request(&mut socket).await;
            drop(socket);
        });
    })
    .await;
    let good = ok_fcgi_door("eof-retry-ok").await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server {}; server {}; }}",
            dropped.addr, good.addr
        ),
        "fastcgi_pass u;\nfastcgi_next_upstream error;",
    ))
    .await;
    let response = ask(running.addr, &get("/app")).await;
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    assert!(response.contains("eof-retry-ok"), "{response}");
    assert_eq!(good.accepts.load(Ordering::SeqCst), 1);
    running.stop().await;
    dropped.stop().await;
    good.stop().await;
}

#[tokio::test]
async fn scgi_uwsgi_next_upstream_invalid_header_retries_malformed_head() {
    for (kind, family, pass) in [
        (Kind::Scgi, "scgi", "scgi_pass"),
        (Kind::Uwsgi, "uwsgi", "uwsgi_pass"),
    ] {
        let bad = adapter_door(kind, |_| b"BadHeaderNoColon\r\n\r\n".to_vec()).await;
        let good = adapter_door(kind, |_| adapter_http("200 OK", "adapter-invalid-ok")).await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                bad.addr, good.addr
            ),
            &format!("{pass} u;\n{family}_next_upstream invalid_header;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{family}: {response}");
        assert!(
            response.contains("adapter-invalid-ok"),
            "{family}: {response}"
        );
        assert_eq!(hit_count(&good), 1, "{family}");
        running.stop().await;
        bad.stop().await;
        good.stop().await;

        let bad = adapter_door(kind, |_| b"BadHeaderNoColon\r\n\r\n".to_vec()).await;
        let good = adapter_door(kind, |_| adapter_http("200 OK", "must-not-see")).await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {}; server {}; }}",
                bad.addr, good.addr
            ),
            &format!("{pass} u;\n{family}_next_upstream error;"),
        ))
        .await;
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 502"), "{family}: {response}");
        assert_eq!(
            hit_count(&good),
            0,
            "{family}: error must not imply invalid_header"
        );
        running.stop().await;
        bad.stop().await;
        good.stop().await;
    }
}

#[test]
fn fastcgi_upstream_unix_server_is_parsed_cross_platform() {
    let config = load_ok(&conf(
        "upstream u { server unix:/tmp/nginr-php.sock; keepalive 4; }",
        "fastcgi_keep_conn on;\nfastcgi_pass u;",
    ));
    let app = config.sites[0].locations[0].app.as_ref().unwrap();
    assert_eq!(
        app.test_group_endpoints(),
        vec![Endpoint::Unix("/tmp/nginr-php.sock".into())]
    );
    assert_eq!(app.test_pool_settings(), Some((4, Duration::from_secs(60))));

    // A mixed group keeps both the TCP and the Unix peers in config order.
    let config = load_ok(&conf(
        "upstream u { server 127.0.0.1:9; server unix:/tmp/nginr-php2.sock; keepalive 4; }",
        "fastcgi_pass u;",
    ));
    let app = config.sites[0].locations[0].app.as_ref().unwrap();
    assert_eq!(
        app.test_group_endpoints(),
        vec![
            Endpoint::Tcp("127.0.0.1:9".parse().unwrap()),
            Endpoint::Unix("/tmp/nginr-php2.sock".into())
        ]
    );

    for bad in [
        "unix:",
        "unix:relative.sock",
        "unix:/tmp/with\u{1}control.sock",
    ] {
        let err = load_err(&conf(
            &format!("upstream u {{ server {bad}; }}"),
            "fastcgi_pass u;",
        ));
        assert!(err.contains("unix:/путь"), "{bad:?}: {err}");
    }
    let err = load_err(&conf(
        "resolver 127.0.0.1; upstream u { server unix:/tmp/nginr-php3.sock resolve; }",
        "fastcgi_pass u;",
    ));
    assert!(err.contains("resolve"), "{err}");
}

#[test]
fn fcgi_pool_key_distinguishes_unix_paths_tcp_and_protocol() {
    use super::pool::Key;
    let a = Key {
        kind: Kind::Fastcgi,
        addr: Endpoint::Unix("/tmp/a.sock".into()),
    };
    let b = Key {
        kind: Kind::Fastcgi,
        addr: Endpoint::Unix("/tmp/b.sock".into()),
    };
    let tcp = Key {
        kind: Kind::Fastcgi,
        addr: Endpoint::Tcp("127.0.0.1:9000".parse().unwrap()),
    };
    let scgi = Key {
        kind: Kind::Scgi,
        addr: Endpoint::Unix("/tmp/a.sock".into()),
    };
    assert_eq!(a, a.clone());
    assert_ne!(a, b);
    assert_ne!(a, tcp);
    assert_ne!(a, scgi);
    assert_ne!(scgi, tcp);
}

#[cfg(unix)]
#[tokio::test]
async fn fastcgi_unix_upstream_keepalive_pool_reuses_connection_and_applies_limits() {
    use tokio::net::UnixListener;

    struct UnixDoor {
        accepts: Arc<AtomicU32>,
        requests: Arc<AtomicU32>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    async fn unix_door(path: &std::path::Path) -> UnixDoor {
        // A Unix listener does not unlink its pathname on drop; the test
        // re-binds the same socket path across sub-cases.
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).unwrap();
        let accepts = Arc::new(AtomicU32::new(0));
        let requests = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let opened = Arc::clone(&accepts);
        let accepted_requests = Arc::clone(&requests);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let requests = Arc::clone(&accepted_requests);
                let stop = stop.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = async move {
                            while read_fcgi_request(&mut socket).await.is_some() {
                                requests.fetch_add(1, Ordering::SeqCst);
                                if socket.write_all(&fcgi_stdout(FCGI_PAGE)).await.is_err() {
                                    break;
                                }
                            }
                        } => {}
                    }
                });
            }
        });
        UnixDoor {
            accepts,
            requests,
            shutdown,
            task,
        }
    }

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("php.sock");
    let socket = path.display().to_string();

    // keep_conn on + upstream keepalive N: both requests reuse one Unix conn.
    let door = unix_door(&path).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server unix:{socket}; keepalive 2; }}\nfastcgi_keep_conn on;"),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
        assert_eq!(response.matches("pool-ok").count(), 1, "{response}");
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 1, "unix conn reused");
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.shutdown.cancel();
    let _ = door.task.await;

    // keepalive off: the same upstream opens a new Unix connection per request.
    let door = unix_door(&path).await;
    let running = Running::boot(&conf(
        &format!("upstream u {{ server unix:{socket}; keepalive 2; }}"),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.shutdown.cancel();
    let _ = door.task.await;

    // keepalive_requests 1 closes the Unix connection after its only request.
    let door = unix_door(&path).await;
    let running = Running::boot(&conf(
        &format!(
            "upstream u {{ server unix:{socket}; keepalive 4; keepalive_requests 1; }}\nfastcgi_keep_conn on;"
        ),
        "fastcgi_pass u;",
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.shutdown.cancel();
    let _ = door.task.await;

    // Direct fastcgi_pass unix:/path has no upstream keepalive module: with
    // keep_conn on nginx still opens a new connection per request.
    let door = unix_door(&path).await;
    let running = Running::boot(&conf(
        "fastcgi_keep_conn on;",
        &format!("fastcgi_pass unix:{socket};"),
    ))
    .await;
    for _ in 0..2 {
        let response = ask(running.addr, &get("/app")).await;
        assert!(response.starts_with("HTTP/1.1 200"), "{response}");
    }
    assert_eq!(door.accepts.load(Ordering::SeqCst), 2);
    assert_eq!(door.requests.load(Ordering::SeqCst), 2);
    running.stop().await;
    door.shutdown.cancel();
    let _ = door.task.await;
}

include!("tests_fastcgi_buffering.rs");
include!("tests_app_buffering.rs");
