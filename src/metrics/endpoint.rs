//! HTTP-эндпоинт метрик: TCP-сервер, разбор запроса, авторизация и маршрутизация.

use std::sync::Arc;
use std::time::Duration;

use ring::digest::{digest, SHA256};
use subtle::ConstantTimeEq;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::config::{EndpointConfig, METRICS_LISTEN_ENV};
use super::prometheus::{prometheus_text, PROMETHEUS_CONTENT_TYPE};
use super::snapshot::snapshot_json;
use crate::config::Config;
use crate::extra::Live;

/// Максимальный размер заголовков запроса к HTTP-эндпоинту.
const MAX_REQUEST_HEAD_BYTES: usize = 8 * 1024;
/// Таймаут чтения заголовков запроса к HTTP-эндпоинту.
const REQUEST_HEAD_TIMEOUT: Duration = Duration::from_secs(5);
/// Таймаут записи ответа HTTP-эндпоинта (защита от медленного читателя).
const RESPONSE_WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Предел одновременных соединений HTTP-эндпоинта.
const MAX_ENDPOINT_CONNECTIONS: usize = 64;
/// Небольшая задержка ответа после неудачной авторизации.
const FAILED_AUTH_DELAY: Duration = Duration::from_millis(100);

/// Занимает TCP-порт HTTP-эндпоинта. Ошибка возвращается строкой для журнала.
pub(crate) async fn bind_endpoint(endpoint: &EndpointConfig) -> Result<TcpListener, String> {
    TcpListener::bind(endpoint.listen).await.map_err(|err| {
        format!(
            "{METRICS_LISTEN_ENV}={}: не удалось слушать HTTP-эндпоинт метрик: {err}",
            endpoint.listen
        )
    })
}

/// Состояние, общее для обработчиков соединений эндпоинта.
#[derive(Clone)]
struct EndpointState {
    token: Option<Arc<str>>,
    live: Arc<Live>,
    config: Arc<Config>,
}

/// Фоновая задача HTTP-эндпоинта. Останавливается по `shutdown`, переставая
/// принимать соединения; обработчики тоже видят отмену и завершаются.
pub(crate) async fn run_endpoint(
    listener: TcpListener,
    endpoint: EndpointConfig,
    live: Arc<Live>,
    config: Config,
    shutdown: CancellationToken,
) {
    let state = EndpointState {
        token: endpoint.token,
        live,
        config: Arc::new(config),
    };
    let permits = Arc::new(Semaphore::new(MAX_ENDPOINT_CONNECTIONS));
    let mut connections = JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        let permit = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            permit = Arc::clone(&permits).acquire_owned() => match permit {
                Ok(permit) => permit,
                Err(_) => break,
            },
        };
        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            result = listener.accept() => result,
        };
        match accepted {
            Ok((stream, _peer)) => {
                let state = state.clone();
                let stop = shutdown.clone();
                connections.spawn(async move {
                    let _permit = permit;
                    serve_endpoint_connection(stream, state, stop).await;
                });
            }
            Err(err) => {
                if shutdown.is_cancelled() {
                    break;
                }
                tracing::warn!(target: "metrics", %err, "HTTP-эндпоинт метрик: ошибка accept");
                tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(Duration::from_millis(50)) => {}
                }
            }
        }
    }
    let _ = tokio::time::timeout(Duration::from_millis(200), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    connections.abort_all();
}

enum HeadRead {
    Eof,
    TooLarge,
    Invalid,
    Head(String),
}

async fn read_request_head(stream: &mut TcpStream) -> HeadRead {
    let mut buffer = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(end) = head_end(&buffer) {
            return match String::from_utf8(buffer[..end].to_vec()) {
                Ok(head) => HeadRead::Head(head),
                Err(_) => HeadRead::Invalid,
            };
        }
        if buffer.len() >= MAX_REQUEST_HEAD_BYTES {
            return HeadRead::TooLarge;
        }
        let room = MAX_REQUEST_HEAD_BYTES - buffer.len();
        let limit = room.min(chunk.len());
        match stream.read(&mut chunk[..limit]).await {
            Ok(0) => {
                return if buffer.is_empty() {
                    HeadRead::Eof
                } else {
                    HeadRead::Invalid
                };
            }
            Ok(read) => buffer.extend_from_slice(&chunk[..read]),
            Err(_) => return HeadRead::Eof,
        }
    }
}

fn head_end(buffer: &[u8]) -> Option<usize> {
    buffer
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .or_else(|| buffer.windows(2).position(|window| window == b"\n\n"))
}

struct ParsedRequest {
    method: String,
    path: String,
    authorization: Vec<String>,
}

fn parse_request_head(head: &str) -> Result<ParsedRequest, ()> {
    let mut lines = head
        .split('\n')
        .map(|line| line.strip_suffix('\r').unwrap_or(line));
    let request_line = lines.next().ok_or(())?;
    let mut parts = request_line.split(' ');
    let method = parts.next().ok_or(())?;
    let target = parts.next().ok_or(())?;
    let version = parts.next().ok_or(())?;
    if method.is_empty() || target.is_empty() || parts.next().is_some() {
        return Err(());
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(());
    }
    if !method.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(());
    }
    let mut authorization = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let (name, value) = line.split_once(':').ok_or(())?;
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
        {
            return Err(());
        }
        if name.eq_ignore_ascii_case("authorization") {
            authorization.push(value.trim().to_string());
        }
    }
    let path = target_path(target).ok_or(())?;
    Ok(ParsedRequest {
        method: method.to_string(),
        path,
        authorization,
    })
}

fn target_path(target: &str) -> Option<String> {
    if !target.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let mut rest = target;
    if let Some(after_scheme) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        rest = match after_scheme.find('/') {
            Some(index) => &after_scheme[index..],
            None => "/",
        };
    }
    if !rest.starts_with('/') {
        return None;
    }
    let path = rest.split('?').next().unwrap_or(rest);
    if path.is_empty() {
        return Some("/".to_string());
    }
    Some(path.to_string())
}

fn token_allows(parsed: &ParsedRequest, token: Option<&str>) -> bool {
    let Some(token) = token else {
        return true;
    };
    if parsed.authorization.len() != 1 {
        return false;
    }
    let value = parsed.authorization[0].as_bytes();
    const PREFIX: &[u8] = b"Bearer ";
    if value.len() < PREFIX.len() || !value[..PREFIX.len()].eq_ignore_ascii_case(PREFIX) {
        return false;
    }
    let credential = &value[PREFIX.len()..];
    let expected = digest(&SHA256, token.as_bytes());
    let actual = digest(&SHA256, credential);
    bool::from(actual.as_ref().ct_eq(expected.as_ref()))
}

fn http_response(
    status: u16,
    reason: &'static str,
    content_type: &'static str,
    body: &[u8],
    head_only: bool,
    extra: &[(&'static str, &'static str)],
) -> Vec<u8> {
    let mut head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n",
        body.len()
    );
    for (name, value) in extra {
        head.push_str(name);
        head.push_str(": ");
        head.push_str(value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    let mut out = head.into_bytes();
    if !head_only {
        out.extend_from_slice(body);
    }
    out
}

async fn write_response(stream: &mut TcpStream, response: &[u8], shutdown: &CancellationToken) {
    tokio::select! {
        biased;
        () = shutdown.cancelled() => {}
        _ = tokio::time::timeout(RESPONSE_WRITE_TIMEOUT, async {
            if stream.write_all(response).await.is_ok() {
                let _ = stream.shutdown().await;
            }
        }) => {
        }
    }
}

async fn serve_endpoint_connection(
    mut stream: TcpStream,
    state: EndpointState,
    shutdown: CancellationToken,
) {
    let _ = stream.set_nodelay(true);
    let head = tokio::select! {
        biased;
        () = shutdown.cancelled() => return,
        result = tokio::time::timeout(REQUEST_HEAD_TIMEOUT, read_request_head(&mut stream)) => {
            match result {
                Err(_) => {
                    let response = http_response(
                        408,
                        "Request Timeout",
                        "text/plain; charset=utf-8",
                        b"request timeout\n",
                        false,
                        &[],
                    );
                    write_response(&mut stream, &response, &shutdown).await;
                    return;
                }
                Ok(head) => head,
            }
        }
    };
    let parsed = match head {
        HeadRead::Head(head) => parse_request_head(&head).ok(),
        HeadRead::Eof => return,
        HeadRead::TooLarge => {
            let response = http_response(
                431,
                "Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                b"request headers too large\n",
                false,
                &[],
            );
            write_response(&mut stream, &response, &shutdown).await;
            return;
        }
        HeadRead::Invalid => None,
    };
    let Some(parsed) = parsed else {
        let response = http_response(
            400,
            "Bad Request",
            "text/plain; charset=utf-8",
            b"bad request\n",
            false,
            &[],
        );
        write_response(&mut stream, &response, &shutdown).await;
        return;
    };
    let head_only = parsed.method == "HEAD";
    let response = if parsed.method != "GET" && parsed.method != "HEAD" {
        http_response(
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"method not allowed\n",
            false,
            &[("Allow", "GET, HEAD")],
        )
    } else {
        match parsed.path.as_str() {
            "/healthz" => http_response(
                200,
                "OK",
                "text/plain; charset=utf-8",
                b"ok\n",
                head_only,
                &[],
            ),
            "/metrics" | "/metrics/prometheus" => {
                if !token_allows(&parsed, state.token.as_deref()) {
                    tokio::select! {
                        biased;
                        () = shutdown.cancelled() => return,
                        _ = tokio::time::sleep(FAILED_AUTH_DELAY) => {}
                    }
                    http_response(
                        401,
                        "Unauthorized",
                        "text/plain; charset=utf-8",
                        b"unauthorized\n",
                        head_only,
                        &[("WWW-Authenticate", "Bearer")],
                    )
                } else {
                    let (content_type, body) = if parsed.path == "/metrics" {
                        (
                            "application/json",
                            snapshot_json(&state.live, &state.config),
                        )
                    } else {
                        (
                            PROMETHEUS_CONTENT_TYPE,
                            prometheus_text(&state.live, &state.config),
                        )
                    };
                    http_response(200, "OK", content_type, body.as_bytes(), head_only, &[])
                }
            }
            _ => http_response(
                404,
                "Not Found",
                "text/plain; charset=utf-8",
                b"not found\n",
                head_only,
                &[],
            ),
        }
    };
    write_response(&mut stream, &response, &shutdown).await;
}
