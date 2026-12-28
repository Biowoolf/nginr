use std::collections::HashMap;
use std::future::Future;
use std::io::{self, ErrorKind, IoSlice};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame, Incoming};
use hyper::{header, HeaderMap, Method, Request, Response, StatusCode, Uri, Version};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::{sleep_until, Sleep};

use crate::access::{self, Satisfy, SlotGuard};
use crate::config::{
    AccessLogSink, AddHeader, HttpCore, Location, LocationKind, Reply, ServerTokens, Site,
};
use crate::extra;
use crate::otel;
use crate::reply::{self, OutMeta};
use crate::trace;
use crate::vars::{self, Effect, HttpVars, Op};

mod access_log;
mod dav;
mod h1;
mod handle;
#[path = "h2.rs"]
mod http2_conn;
#[path = "h3.rs"]
mod http3_conn;
mod limited_io;
mod media;
mod phase;
mod prepare;
mod route;
mod screen;
mod sendfile;
pub(crate) use sendfile::{plain as sendfile_plain, SendfileConn};
pub(crate) fn sendfile_none() -> SendfileConn {
    SendfileConn::default()
}
mod static_files;

use access_log::*;
use dav::dav_answer;
use handle::*;
use limited_io::*;
use prepare::*;
use route::*;
use screen::*;

pub use h1::serve_connection;
pub use http2_conn::serve_h2;
pub(crate) use http3_conn::serve_h3;
pub(crate) use prepare::encode_path;
pub(crate) use prepare::select_location;
use static_files::*;
pub(crate) use static_files::{file_mtime, forget_small_path, static_etag};

pub(crate) type RespBody = BoxBody<Bytes, io::Error>;

/// Как дошло соединение: TLS и один заголовок Alt-Svc, если на этом адресе открыт QUIC.
pub(crate) struct Transport {
    pub https: bool,
    pub alt_svc: Option<header::HeaderValue>,
    pub live: Arc<extra::Live>,
    /// Локальный адрес принятого соединения (для `$server_addr`/`$server_port`).
    pub local: SocketAddr,
    /// Plain TCP-сокет и слот плана `sendfile`. Пусто на TLS/HTTP/2/HTTP/3.
    pub sendfile: sendfile::SendfileConn,
}

tokio::task_local! {
    static H2_CHUNK: usize;
    static H3_TUNNEL: Mutex<Option<crate::apps::H3Connect>>;
}

const H2_PENDING_RESET_STREAMS: usize = 20;
const H2_LOCAL_ERROR_RESET_STREAMS: usize = 10;
const SMALL_FILE: u64 = 64 * 1024;
/// Порция потоковой отдачи готового файла вне HTTP/2: 64 КиБ, как и порог
/// `SMALL_FILE`. В HTTP/2 размер по-прежнему задаёт `http2_chunk_size` (H2_CHUNK).
const STREAM_FILE_CHUNK: usize = 64 * 1024;

pub(crate) fn disable_nagle(socket: &tokio::net::TcpStream) {
    let _ = socket.set_nodelay(true);
}

pub(crate) fn text_response(status: StatusCode) -> Response<RespBody> {
    let msg = match status.as_u16() {
        400 => "неверный запрос\n",
        401 => "нужна авторизация\n",
        403 => "запрещено\n",
        404 => "не найдено\n",
        405 => "метод не поддерживается\n",
        409 => "конфликт\n",
        413 => "тело больше лимита\n",
        415 => "тип не поддерживается\n",
        416 => "диапазон вне файла\n",
        500 => "ошибка сервера\n",
        502 => "ошибка шлюза\n",
        503 => "сервис недоступен\n",
        504 => "таймаут шлюза\n",
        _ => "ошибка\n",
    };
    let bytes = Bytes::from(msg);
    let len = bytes.len();
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

fn empty_body() -> RespBody {
    empty_full(Bytes::new())
}

fn empty_full(bytes: Bytes) -> RespBody {
    Full::new(bytes).map_err(|err| match err {}).boxed()
}

fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex(bytes[index + 1])?;
            let lo = hex(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

#[cfg(test)]
pub(crate) async fn read_response<R>(socket: &mut R) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut raw = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        if raw.len() > 1024 * 1024 {
            return Err(io::Error::new(ErrorKind::InvalidData, "заголовок ответа"));
        }
        let n = socket.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(ErrorKind::UnexpectedEof, "обрыв"));
        }
        raw.extend_from_slice(&tmp[..n]);
        if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = &raw[..header_end];
    let mut body = raw[header_end + 4..].to_vec();
    let header_bytes = raw[..header_end + 4].to_vec();
    if let Some(len) = header_content_length(head) {
        while body.len() < len {
            let n = socket.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(len);
        let mut out = header_bytes;
        out.extend(body);
        return Ok(out);
    }
    if header_is_chunked(head) {
        let decoded = read_chunks(socket, &mut body, &mut tmp).await?;
        let mut out = header_bytes;
        out.extend(decoded);
        return Ok(out);
    }
    loop {
        match socket.read(&mut tmp).await {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(err)
                if matches!(
                    err.kind(),
                    ErrorKind::ConnectionReset | ErrorKind::ConnectionAborted
                ) =>
            {
                break
            }
            Err(err) => return Err(err),
        }
    }
    let mut out = header_bytes;
    out.extend(body);
    Ok(out)
}

#[cfg(test)]
fn header_content_length(head: &[u8]) -> Option<usize> {
    let text = String::from_utf8_lossy(head);
    for line in text.split("\r\n") {
        let Some(rest) = line
            .strip_prefix("Content-Length:")
            .or_else(|| line.strip_prefix("content-length:"))
        else {
            continue;
        };
        return rest.trim().parse().ok();
    }
    None
}

#[cfg(test)]
fn header_is_chunked(head: &[u8]) -> bool {
    let text = String::from_utf8_lossy(head);
    text.split("\r\n").any(|line| {
        let Some(rest) = line
            .strip_prefix("Transfer-Encoding:")
            .or_else(|| line.strip_prefix("transfer-encoding:"))
        else {
            return false;
        };
        rest.split(',')
            .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
    })
}

#[cfg(test)]
async fn read_chunks<R>(socket: &mut R, rest: &mut Vec<u8>, tmp: &mut [u8]) -> io::Result<Vec<u8>>
where
    R: AsyncRead + Unpin,
{
    let mut decoded = Vec::new();
    loop {
        let line_end = loop {
            if let Some(pos) = rest.windows(2).position(|part| part == b"\r\n") {
                break pos;
            }
            let n = socket.read(tmp).await?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "обрыв"));
            }
            rest.extend_from_slice(&tmp[..n]);
        };
        let line = std::str::from_utf8(&rest[..line_end]).unwrap_or("");
        let size_hex = line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(size_hex, 16)
            .map_err(|_| io::Error::new(ErrorKind::InvalidData, "chunk"))?;
        rest.drain(..line_end + 2);
        if size == 0 {
            break;
        }
        while rest.len() < size + 2 {
            let n = socket.read(tmp).await?;
            if n == 0 {
                return Err(io::Error::new(ErrorKind::UnexpectedEof, "обрыв"));
            }
            rest.extend_from_slice(&tmp[..n]);
        }
        decoded.extend_from_slice(&rest[..size]);
        rest.drain(..size + 2);
    }
    Ok(decoded)
}

#[cfg(test)]
use crate::config::{Config, FileBase, Files, GzipStatic, TryItem};
#[cfg(test)]
use futures_util::TryStreamExt;
#[cfg(test)]
use http_body_util::StreamBody;
#[cfg(test)]
use hyper::server::conn::http1;
#[cfg(test)]
use hyper::service::service_fn;
#[cfg(test)]
use hyper_util::rt::TokioIo;
#[cfg(test)]
use std::path::{Path, PathBuf};
#[cfg(test)]
use std::sync::atomic::AtomicU32;
#[cfg(test)]
use tokio::io::AsyncReadExt;
#[cfg(test)]
use tokio_util::sync::CancellationToken;

#[cfg(test)]
mod tests {
    use super::http3_conn::{
        absorb_h3_body, answer_h3_inner, read_h3_request_body, H3Body, H3BodyFail, H3Recv,
        H3RecvFuture,
    };
    use super::*;
    use tokio::io::AsyncWriteExt;

    fn join_request(base: &Path, raw: &str) -> Result<PathBuf, StatusCode> {
        let decoded = percent_decode(raw).map_err(|_| StatusCode::BAD_REQUEST)?;
        join_decoded(base, &decoded)
    }

    fn marker(kind: LocationKind, name: &str) -> Location {
        Location {
            kind,
            files: Some(Files {
                base: FileBase::Root(PathBuf::from(name)),
                index: vec!["index.html".to_string()],
                try_files: vec![TryItem::Uri, TryItem::UriDir, TryItem::Status(404)],
                error_page: std::collections::BTreeMap::new(),
            }),
            proxy: None,
            grpc: None,
            app: None,
            reply: Arc::new(Reply::default()),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            extra: extra::Extra::default(),
        }
    }

    fn chosen<'a>(locations: &'a [Location], path: &str) -> &'a str {
        let location = select_location(locations, path).unwrap();
        location
            .files
            .as_ref()
            .unwrap()
            .base
            .path()
            .to_str()
            .unwrap()
    }

    #[test]
    fn dotdot_and_percent_dotdot_stay_out() {
        let base = Path::new("jail");
        for path in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2E%2E/secret.txt",
            "/%2e%2e%5Csecret.txt",
            "/foo/%2e%2e/secret.txt",
        ] {
            assert!(
                matches!(join_request(base, path), Err(StatusCode::BAD_REQUEST)),
                "{path}"
            );
        }
        let inside = join_request(base, "/hello.txt").unwrap();
        assert!(inside.ends_with("hello.txt"));
        assert!(!inside.ends_with("secret.txt"));
    }

    #[tokio::test]
    async fn disable_nagle_sets_nodelay() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let connect = tokio::spawn(async move {
            let socket = tokio::net::TcpStream::connect(addr).await.unwrap();
            disable_nagle(&socket);
            assert!(socket.nodelay().unwrap());
        });
        let _accepted = listener.accept().await.unwrap();
        connect.await.unwrap();
    }

    #[tokio::test]
    async fn small_and_large_files_return_every_byte() {
        use http_body_util::BodyExt;
        let dir = tempfile::tempdir().unwrap();
        let small_path = dir.path().join("small.txt");
        let large_path = dir.path().join("large.bin");
        std::fs::write(&small_path, b"abc").unwrap();
        let mut big = vec![0u8; 70 * 1024];
        big[0] = b'A';
        big[70 * 1024 - 1] = b'Z';
        std::fs::write(&large_path, &big).unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let reply = Reply::default();
        let headers = HeaderMap::new();
        let small = file_response(&base, small_path, false, StatusCode::OK, &reply, &headers).await;
        let large = file_response(&base, large_path, false, StatusCode::OK, &reply, &headers).await;
        let small_body = small.into_body().collect().await.unwrap().to_bytes();
        let large_body = large.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(small_body.as_ref(), b"abc");
        assert_eq!(large_body.len(), 70 * 1024);
        assert_eq!(large_body[0], b'A');
        assert_eq!(large_body[large_body.len() - 1], b'Z');
    }

    #[tokio::test]
    async fn symlink_outside_root_is_rejected_and_inside_is_served() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();
        std::fs::write(root.path().join("inside.txt"), b"INSIDE").unwrap();
        let leak = root.path().join("leak.txt");
        let alias = root.path().join("alias.txt");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(secret.as_path(), leak.as_path()).is_ok()
                    && std::os::unix::fs::symlink(root.path().join("inside.txt"), alias.as_path())
                        .is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&secret, &leak).is_ok()
                    && std::os::windows::fs::symlink_file(root.path().join("inside.txt"), &alias)
                        .is_ok()
            }
        };
        if !linked {
            return;
        }
        let base = tokio::fs::canonicalize(root.path()).await.unwrap();
        // default disable_symlinks off: как nginx, цель вне корня читается.
        let outside_hit = existing_file(&base, &base.join("leak.txt"))
            .await
            .unwrap()
            .expect("symlink наружу при default");
        let leaked = tokio::fs::read(&outside_hit).await.unwrap();
        assert_eq!(leaked, b"SECRET");
        let inside = existing_file(&base, &base.join("alias.txt")).await.unwrap();
        let inside = inside.expect("файл внутри корня");
        let bytes = tokio::fs::read(&inside).await.unwrap();
        assert_eq!(bytes, b"INSIDE");
        let strict = HttpCore {
            disable_symlinks: crate::config::DisableSymlinks::On,
            ..HttpCore::default()
        };
        let denied = existing_file_checked(&strict, &base, &base.join("leak.txt")).await;
        assert!(matches!(denied, Err(StatusCode::FORBIDDEN)));
    }

    #[tokio::test]
    async fn opened_file_stays_inside_root_after_path_check() {
        let root = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("secret.txt"), b"SECRET").unwrap();
        std::fs::write(root.path().join("inside.txt"), b"INSIDE").unwrap();
        let base = tokio::fs::canonicalize(root.path()).await.unwrap();
        let core = HttpCore::default();
        let mut inside = open_under(&core, &base, &base.join("inside.txt"))
            .await
            .expect("файл внутри корня");
        let mut body = Vec::new();
        tokio::io::AsyncReadExt::read_to_end(&mut inside, &mut body)
            .await
            .unwrap();
        assert_eq!(body, b"INSIDE");
        let leak = root.path().join("leak.txt");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(outside.path().join("secret.txt"), &leak).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(outside.path().join("secret.txt"), &leak).is_ok()
            }
        };
        if linked {
            let mut opened = open_under(&core, &base, &leak)
                .await
                .expect("default следует symlink как nginx");
            let mut leaked = Vec::new();
            tokio::io::AsyncReadExt::read_to_end(&mut opened, &mut leaked)
                .await
                .unwrap();
            assert_eq!(leaked, b"SECRET");
            let strict = HttpCore {
                disable_symlinks: crate::config::DisableSymlinks::On,
                ..HttpCore::default()
            };
            let denied = open_under(&strict, &base, &leak).await;
            assert!(denied.is_err(), "при disable_symlinks on ссылка запрещена");
        }
    }

    #[tokio::test]
    async fn http1_rejects_ambiguous_length_and_duplicate_host() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            "events { worker_connections 16; } http { server { listen 127.0.0.1:0; root \".\"; location / { return 200 \"ok\"; } } }",
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let both = raw_http1(
            addr,
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\n",
        )
        .await;
        assert!(
            both.is_empty() || both.starts_with("HTTP/1.1 400"),
            "Content-Length вместе с Transfer-Encoding: {both}"
        );
        let hosts = raw_http1(
            addr,
            "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            hosts.is_empty() || hosts.starts_with("HTTP/1.1 400"),
            "два Host: {hosts}"
        );
        let ok = raw_http1(
            addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn mutated_http1_heads_do_not_panic() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            "events { worker_connections 16; } http { server { listen 127.0.0.1:0; root \".\"; location / { return 200 \"ok\"; } } }",
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let seeds = [
            "GET / HTTP/1.1\r\nHost: t\r\n\r\n",
            "GET / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n",
            "POST / HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ];
        let junk = [
            "Host: x\r\n",
            "Content-Length: 1\r\n",
            "Transfer-Encoding: chunked\r\n",
            "X-Foo: bar\r\n",
            " folded\r\n",
        ];
        for seed in seeds {
            let _ = raw_http1(addr, seed).await;
            for extra in junk {
                let mutated = seed.replacen("\r\n\r\n", &format!("\r\n{extra}\r\n"), 1);
                let _ = raw_http1(addr, &mutated).await;
            }
        }
        let ok = raw_http1(
            addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(ok.starts_with("HTTP/1.1 200"), "{ok}");
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http2_rejects_transfer_encoding_and_duplicate_host() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            "events { worker_connections 16; } http { server { listen 127.0.0.1:0 http2; root \".\"; location / { return 200 \"ok\"; } } }",
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config.clone()).await;
        let encoding = h2_try(addr, &[("transfer-encoding", "chunked")]).await;
        assert!(
            encoding.is_err()
                || encoding
                    .as_ref()
                    .is_ok_and(|status| status.is_client_error()),
            "HTTP/2 Transfer-Encoding: {encoding:?}"
        );
        let hosts = h2_try(addr, &[("host", "a"), ("host", "b")]).await;
        assert!(
            hosts.is_err() || hosts.as_ref().is_ok_and(|status| *status != StatusCode::OK),
            "HTTP/2 два Host: {hosts:?}"
        );
        shutdown.cancel();
        serve.await.unwrap();

        let (status, _, _) =
            h3_call_headers(&config, Method::GET, "/", &[("host", "a"), ("host", "b")]).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, _) = h3_call_headers(
            &config,
            Method::GET,
            "/",
            &[("transfer-encoding", "chunked")],
        )
        .await;
        assert_ne!(status, StatusCode::OK);
    }

    async fn h2_try(addr: SocketAddr, extra: &[(&str, &str)]) -> Result<StatusCode, String> {
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|err| err.to_string())?;
        let (mut client, conn) = h2::client::handshake(tcp)
            .await
            .map_err(|err| err.to_string())?;
        tokio::spawn(conn);
        let mut builder = Request::builder().method(Method::GET).uri("/");
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).map_err(|err| err.to_string())?;
        let (response, _send) = client
            .send_request(request, true)
            .map_err(|err| err.to_string())?;
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .map_err(|err| err.to_string())?
            .map_err(|err| err.to_string())?;
        Ok(response.status())
    }

    async fn raw_http1(addr: SocketAddr, request: &str) -> String {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(3), read_response(&mut client))
            .await
            .unwrap_or(Ok(Vec::new()))
            .unwrap_or_default();
        String::from_utf8_lossy(&raw).into_owned()
    }

    #[test]
    fn nul_and_broken_percent_are_rejected() {
        assert!(matches!(
            join_request(Path::new("jail"), "/%00"),
            Err(StatusCode::BAD_REQUEST)
        ));
        assert!(matches!(
            join_request(Path::new("jail"), "/%2"),
            Err(StatusCode::BAD_REQUEST)
        ));
        assert!(matches!(
            join_request(Path::new("jail"), "/%zz"),
            Err(StatusCode::BAD_REQUEST)
        ));
    }

    #[test]
    fn mutated_percent_decode_does_not_panic() {
        let seeds = ["/", "/a", "/%2e%2e/x", "/%00", "/%%", "/%zz", "/a%2", "/%"];
        let junk = ["", "%", "%2", "%zz", "\0", "..", "%2e%2e", "\\", "?"];
        for seed in seeds {
            let _ = percent_decode(seed);
            for extra in junk {
                let _ = percent_decode(&format!("{seed}{extra}"));
                if !seed.is_empty() {
                    let cut = seed.len() / 2;
                    let _ = percent_decode(&format!("{}{extra}{}", &seed[..cut], &seed[cut..]));
                }
            }
        }
    }

    #[test]
    fn most_specific_location_wins() {
        let locations = vec![
            marker(
                LocationKind::Prefix {
                    path: "/".to_string(),
                    skip_regex: false,
                },
                "root",
            ),
            marker(
                LocationKind::Prefix {
                    path: "/assets".to_string(),
                    skip_regex: false,
                },
                "assets",
            ),
            marker(LocationKind::Exact("/exact.txt".to_string()), "exact"),
            marker(
                LocationKind::Prefix {
                    path: "/safe".to_string(),
                    skip_regex: true,
                },
                "safe",
            ),
            marker(
                LocationKind::Regex {
                    ignore_case: false,
                    compiled: regex::Regex::new(r"\.txt$").unwrap(),
                },
                "regex",
            ),
        ];
        assert_eq!(chosen(&locations, "/"), "root");
        assert_eq!(chosen(&locations, "/assets/page.html"), "assets");
        assert_eq!(chosen(&locations, "/assets-evil"), "root");
        assert_eq!(chosen(&locations, "/note.txt"), "regex");
        assert_eq!(chosen(&locations, "/exact.txt"), "exact");
        assert_eq!(chosen(&locations, "/safe/a.txt"), "safe");
    }

    #[test]
    fn unknown_host_uses_default_server() {
        let sites = vec![
            Site {
                names: vec!["app.test".to_string()],
                default: false,
                extra: crate::extra::Extra::default(),
                redirect: None,
                reply: Arc::new(Reply::default()),
                access: crate::access::Access::default(),
                script: Vec::new(),
                rewrite_log: false,
                locations: vec![marker(
                    LocationKind::Prefix {
                        path: "/".to_string(),
                        skip_regex: false,
                    },
                    "app",
                )],
            },
            Site {
                names: vec!["default.test".to_string()],
                default: true,
                extra: crate::extra::Extra::default(),
                redirect: None,
                reply: Arc::new(Reply::default()),
                access: crate::access::Access::default(),
                script: Vec::new(),
                rewrite_log: false,
                locations: vec![marker(
                    LocationKind::Prefix {
                        path: "/".to_string(),
                        skip_regex: false,
                    },
                    "default",
                )],
            },
        ];
        let app = select_site(&sites, Some("app.test")).unwrap();
        assert_eq!(
            app.locations[0]
                .files
                .as_ref()
                .unwrap()
                .base
                .path()
                .to_str()
                .unwrap(),
            "app"
        );
        let fallback = select_site(&sites, Some("other.test")).unwrap();
        assert_eq!(
            fallback.locations[0]
                .files
                .as_ref()
                .unwrap()
                .base
                .path()
                .to_str()
                .unwrap(),
            "default"
        );
        let missing = select_site(&sites, None).unwrap();
        assert!(missing.default);
    }

    // --- access-лог после фактической передачи тела (O1) ---

    use std::collections::{BTreeMap, VecDeque};

    /// Потокобезопасный приёмник событий выбранного target для одного потока теста.
    #[derive(Clone)]
    struct AccessCapture {
        target: &'static str,
        events: Arc<std::sync::Mutex<Vec<BTreeMap<String, String>>>>,
    }

    impl Default for AccessCapture {
        fn default() -> Self {
            Self {
                target: "access",
                events: Arc::new(std::sync::Mutex::new(Vec::new())),
            }
        }
    }

    impl AccessCapture {
        fn events(&self) -> Vec<BTreeMap<String, String>> {
            self.events.lock().unwrap().clone()
        }

        fn one(&self) -> BTreeMap<String, String> {
            let events = self.events();
            assert_eq!(events.len(), 1, "ожидалось одно событие: {events:?}");
            events.into_iter().next().unwrap()
        }
    }

    struct CapturedFields(BTreeMap<String, String>);

    impl tracing::field::Visit for CapturedFields {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            self.0
                .insert(field.name().to_string(), format!("{value:?}"));
        }

        fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
            self.0.insert(field.name().to_string(), value.to_string());
        }

        fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
            self.0.insert(field.name().to_string(), value.to_string());
        }
    }

    impl tracing::Subscriber for AccessCapture {
        fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
            true
        }

        fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
            tracing::span::Id::from_u64(1)
        }

        fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

        fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

        fn event(&self, event: &tracing::Event<'_>) {
            if event.metadata().target() != self.target {
                return;
            }
            let mut fields = CapturedFields(BTreeMap::new());
            event.record(&mut fields);
            self.events.lock().unwrap().push(fields.0);
        }

        fn enter(&self, _span: &tracing::span::Id) {}

        fn exit(&self, _span: &tracing::span::Id) {}
    }

    #[derive(Clone, Copy)]
    enum TestFrame {
        Data(&'static [u8]),
        Trailers,
        Error,
        Pending,
    }

    struct TestBody {
        frames: VecDeque<TestFrame>,
    }

    impl TestBody {
        fn new(frames: impl IntoIterator<Item = TestFrame>) -> Self {
            Self {
                frames: frames.into_iter().collect(),
            }
        }
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = io::Error;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
            match self.frames.pop_front() {
                Some(TestFrame::Data(bytes)) => {
                    Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(bytes)))))
                }
                Some(TestFrame::Trailers) => {
                    let mut trailers = HeaderMap::new();
                    trailers.insert(
                        header::HeaderName::from_static("x-test-trailer"),
                        header::HeaderValue::from_static("1"),
                    );
                    Poll::Ready(Some(Ok(Frame::trailers(trailers))))
                }
                Some(TestFrame::Error) => Poll::Ready(Some(Err(io::Error::other("тестовое тело")))),
                Some(TestFrame::Pending) => Poll::Pending,
                None => Poll::Ready(None),
            }
        }
    }

    fn test_access_fields(method: Method, status: StatusCode) -> AccessFields {
        AccessFields {
            request_id: 7,
            peer: "127.0.0.1:8080".parse().unwrap(),
            method,
            path: AccessPath::Owned("/stream".to_string()),
            status: status.as_u16(),
            started: Instant::now(),
            span: None,
            trace_root: None,
            static_stream: None,
            access_logs: Vec::new(),
            log: None,
        }
    }

    fn test_access_response(
        status: StatusCode,
        method: Method,
        body: RespBody,
    ) -> (Response<RespBody>, AccessFields) {
        (
            Response::builder().status(status).body(body).unwrap(),
            test_access_fields(method, status),
        )
    }

    fn poll_test_body(
        response: &mut Response<RespBody>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        Pin::new(response.body_mut()).poll_frame(&mut cx)
    }

    fn next_frame(response: &mut Response<RespBody>) -> Option<Result<Frame<Bytes>, io::Error>> {
        match poll_test_body(response) {
            Poll::Ready(item) => item,
            Poll::Pending => panic!("тело неожиданно вернуло Pending"),
        }
    }

    fn full_resp(bytes: &'static [u8]) -> RespBody {
        Full::new(Bytes::from_static(bytes))
            .map_err(|err: std::convert::Infallible| match err {})
            .boxed()
    }

    fn field<'a>(event: &'a BTreeMap<String, String>, name: &str) -> &'a str {
        event
            .get(name)
            .unwrap_or_else(|| panic!("нет поля {name}: {event:?}"))
    }

    #[test]
    fn access_stats_counts_only_data_frames() {
        let mut stats = AccessStats::default();
        stats.add_frame(&Frame::data(Bytes::from_static(b"abc")));
        let mut trailers = HeaderMap::new();
        trailers.insert(
            header::HeaderName::from_static("x-test-trailer"),
            header::HeaderValue::from_static("1"),
        );
        stats.add_frame(&Frame::trailers(trailers));
        stats.add_frame(&Frame::data(Bytes::new()));
        stats.add_frame(&Frame::data(Bytes::from_static(b"defg")));
        assert_eq!(stats.bytes_sent, 7);
        assert!(stats.finish(AccessOutcome::Complete));
        assert!(!stats.finish(AccessOutcome::Aborted));
        assert!(!stats.finish(AccessOutcome::Error));
        assert_eq!(stats.outcome, Some(AccessOutcome::Complete));
    }

    #[test]
    fn access_path_collapses_acme_token() {
        let path = AccessPath::new("/.well-known/acme-challenge/secret-token".to_string());
        assert_eq!(path.as_str(), "/.well-known/acme-challenge/");
        let path = AccessPath::new("/stream".to_string());
        assert_eq!(path.as_str(), "/stream");
    }

    #[test]
    fn access_log_hides_acme_token() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let fields = AccessFields {
            path: AccessPath::new("/.well-known/acme-challenge/secret-token".to_string()),
            ..test_access_fields(Method::GET, StatusCode::OK)
        };
        drop(access_logged(Response::new(empty_body()), fields));
        let event = capture.one();
        assert_eq!(field(&event, "path"), "/.well-known/acme-challenge/");
        assert!(!format!("{event:?}").contains("secret-token"));
    }

    #[test]
    fn access_body_logs_sum_of_data_frames_once_at_end() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"ab"),
            TestFrame::Data(b""),
            TestFrame::Data(b"cde"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        assert!(capture.events().is_empty());
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"ab"));
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert!(frame.into_data().unwrap().is_empty());
        assert!(capture.events().is_empty());
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"cde"));
        assert!(capture.events().is_empty());
        assert!(next_frame(&mut response).is_none());

        let event = capture.one();
        assert_eq!(field(&event, "message"), "доступ");
        assert_eq!(field(&event, "bytes_sent"), "5");
        assert_eq!(field(&event, "outcome"), "complete");
        assert_eq!(field(&event, "request_id"), "7");
        assert_eq!(field(&event, "method"), "GET");
        assert_eq!(field(&event, "path"), "/stream");
        assert_eq!(field(&event, "status"), "200");
        assert_eq!(field(&event, "peer"), "127.0.0.1:8080");
        assert!(field(&event, "duration_ms").parse::<u64>().is_ok());
        assert!(!event.contains_key("phase"));
        assert!(!event.contains_key("bytes"));

        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_trailers_complete_without_adding_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"abc"),
            TestFrame::Trailers,
            TestFrame::Data(b"zzz"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(capture.events().is_empty());
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert!(frame.trailers_ref().is_some());
        // trailers завершают поток; даже если тело опросить дальше, событие одно.
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"zzz"));
        assert!(next_frame(&mut response).is_none());

        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "complete");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_error_logs_partial_bytes_once() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"abc"),
            TestFrame::Error,
            TestFrame::Data(b"ignored"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(capture.events().is_empty());
        let error = next_frame(&mut response).unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);

        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "error");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_drop_logs_aborted_with_partial_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([TestFrame::Data(b"abcd"), TestFrame::Pending]).boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abcd"));
        assert!(matches!(poll_test_body(&mut response), Poll::Pending));
        assert!(capture.events().is_empty());
        drop(response);

        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "4");
        assert_eq!(field(&event, "outcome"), "aborted");
    }

    #[test]
    fn access_body_full_body_completes_when_hyper_stops_after_last_frame() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (response, fields) =
            test_access_response(StatusCode::OK, Method::GET, full_resp(b"abc"));
        let mut response = access_logged(response, fields);

        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        // hyper h1 после последнего data-кадра спрашивает is_end_stream() и
        // выбрасывает тело, не вызывая poll_frame() до Ready(None).
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "complete");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[test]
    fn access_body_empty_body_dropped_without_poll_is_complete() {
        let cases = [
            (Method::HEAD, StatusCode::OK, full_resp(b"abc"), Some("3")),
            (Method::GET, StatusCode::NO_CONTENT, empty_body(), None),
            (Method::GET, StatusCode::NOT_MODIFIED, empty_body(), None),
            (Method::GET, StatusCode::OK, empty_body(), None),
            (
                Method::GET,
                StatusCode::OK,
                TestBody::new([TestFrame::Pending]).boxed(),
                Some("0"),
            ),
        ];
        for (method, status, body, length) in cases {
            let capture = AccessCapture::default();
            let guard = tracing::subscriber::set_default(capture.clone());
            let mut response = Response::builder().status(status).body(body).unwrap();
            if let Some(length) = length {
                response.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    header::HeaderValue::from_static(length),
                );
            }
            let fields = test_access_fields(method, status);
            let response = access_logged(response, fields);
            drop(response);
            drop(guard);
            let event = capture.one();
            assert_eq!(field(&event, "outcome"), "complete", "{status}");
            assert_eq!(field(&event, "bytes_sent"), "0", "{status}");
        }
    }

    /// Настоящий hyper h1: один запрос по TCP, возвращает сырой ответ и события
    /// access-лога, снятые с потока теста (без глобального subscriber).
    async fn http1_access_exchange(
        request: &'static [u8],
        response: Response<RespBody>,
        fields: AccessFields,
    ) -> (String, Vec<BTreeMap<String, String>>) {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let response = access_logged(response, fields);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let pending = std::sync::Mutex::new(Some(response));
            let service = service_fn(move |_request: Request<Incoming>| {
                let response = pending.lock().unwrap().take().expect("один запрос");
                async move { Ok::<_, std::convert::Infallible>(response) }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(request).await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        server.await.unwrap();
        (
            String::from_utf8_lossy(&received).into_owned(),
            capture.events(),
        )
    }

    #[tokio::test]
    async fn access_log_fires_after_http1_body_frames() {
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"hello "), TestFrame::Data(b"world")]).boxed();
        let response = Response::builder()
            .header(header::CONNECTION, "close")
            .body(body)
            .unwrap();
        let (received, events) = http1_access_exchange(
            b"GET /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
            response,
            test_access_fields(Method::GET, StatusCode::OK),
        )
        .await;
        // Без Content-Length h1 кодирует тело chunked: куски не склеены в сыром ответе.
        assert!(received.contains("hello") && received.contains("world"));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(field(event, "bytes_sent"), "11");
        assert_eq!(field(event, "outcome"), "complete");
        assert_eq!(field(event, "path"), "/stream");
    }

    #[tokio::test]
    async fn access_log_content_length_is_complete_without_final_poll() {
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"hello "), TestFrame::Data(b"world")]).boxed();
        let response = Response::builder()
            .header(header::CONTENT_LENGTH, "11")
            .header(header::CONNECTION, "close")
            .body(body)
            .unwrap();
        let (received, events) = http1_access_exchange(
            b"GET /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
            response,
            test_access_fields(Method::GET, StatusCode::OK),
        )
        .await;
        // h1 останавливается по Content-Length и выбрасывает тело, не опрашивая его
        // до Ready(None): исход всё равно complete, а байты — фактические 11.
        assert!(received.contains("hello world"));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(field(event, "bytes_sent"), "11");
        assert_eq!(field(event, "outcome"), "complete");
    }

    #[tokio::test]
    async fn access_log_head_without_body_is_complete() {
        let response = Response::builder()
            .header(header::CONTENT_LENGTH, "3")
            .header(header::CONNECTION, "close")
            .body(full_resp(b"abc"))
            .unwrap();
        let (received, events) = http1_access_exchange(
            b"HEAD /stream HTTP/1.1\r\nHost: test\r\nConnection: close\r\n\r\n",
            response,
            test_access_fields(Method::HEAD, StatusCode::OK),
        )
        .await;
        assert!(received.starts_with("HTTP/1.1 200"));
        assert!(!received.contains("abc"));
        assert_eq!(events.len(), 1, "{events:?}");
        let event = &events[0];
        assert_eq!(field(event, "bytes_sent"), "0");
        assert_eq!(field(event, "outcome"), "complete");
        assert_eq!(field(event, "method"), "HEAD");
    }

    // --- потоковая отдача длинных файлов (O6) ---

    /// Детерминированный двоичный паттерн: границы буфера не совпадают с
    /// повторяющимся содержимым, а исходник не раздувается большими массивами.
    fn stream_pattern(len: usize) -> Vec<u8> {
        let mut state = 0x9E37_79B9_u32;
        (0..len)
            .map(|_| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (state >> 24) as u8
            })
            .collect()
    }

    fn content_length(headers: &HeaderMap) -> Option<&str> {
        headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
    }

    fn split_http1_response(received: &[u8]) -> (StatusCode, HeaderMap, Vec<u8>) {
        let end = received
            .windows(4)
            .position(|window| window == b"\r\n\r\n")
            .expect("заголовки ответа");
        let head = std::str::from_utf8(&received[..end]).unwrap();
        let mut lines = head.split("\r\n");
        let status = lines
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .expect("строка статуса");
        let mut headers = HeaderMap::new();
        for line in lines {
            let (name, value) = line.split_once(':').expect("заголовок");
            headers.append(
                header::HeaderName::from_bytes(name.trim().as_bytes()).unwrap(),
                header::HeaderValue::from_str(value.trim()).unwrap(),
            );
        }
        (
            StatusCode::from_u16(status).unwrap(),
            headers,
            received[end + 4..].to_vec(),
        )
    }

    /// Настоящий HTTP/1.1 через TCP: `file_response` формирует ответ, hyper
    /// пишет его в сокет, клиент разбирает заголовки и тело.
    async fn http1_file_exchange(
        base: &Path,
        path: &Path,
        method: Method,
        extra_headers: &[(&str, &str)],
        reply: Reply,
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base = base.to_path_buf();
        let path = path.to_path_buf();
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let pending = std::sync::Mutex::new(Some((base, path, reply)));
            let service = service_fn(move |request: Request<Incoming>| {
                let (base, path, reply) = pending.lock().unwrap().take().expect("один запрос");
                let head = request.method() == Method::HEAD;
                async move {
                    let response =
                        file_response(&base, path, head, StatusCode::OK, &reply, request.headers())
                            .await;
                    Ok::<_, std::convert::Infallible>(response)
                }
            });
            let _ = http1::Builder::new()
                .serve_connection(TokioIo::new(stream), service)
                .await;
        });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut request = format!("{method} /file HTTP/1.1\r\nHost: test\r\nConnection: close\r\n");
        for (name, value) in extra_headers {
            request.push_str(name);
            request.push_str(": ");
            request.push_str(value);
            request.push_str("\r\n");
        }
        request.push_str("\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let mut received = Vec::new();
        client.read_to_end(&mut received).await.unwrap();
        server.await.unwrap();
        split_http1_response(&received)
    }

    async fn collect_data_frames(mut body: RespBody) -> Vec<Bytes> {
        use http_body_util::BodyExt;

        let mut frames = Vec::new();
        while let Some(frame) = body.frame().await {
            if let Ok(data) = frame.unwrap().into_data() {
                frames.push(data);
            }
        }
        frames
    }

    #[tokio::test]
    async fn http1_streamed_file_sizes_preserve_bytes_and_content_length() {
        let dir = tempfile::tempdir().unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let sizes = [
            0usize,
            1,
            SMALL_FILE as usize,
            SMALL_FILE as usize + 1,
            2 * 1024 * 1024 + 17,
        ];
        for (index, len) in sizes.into_iter().enumerate() {
            let payload = stream_pattern(len);
            let path = base.join(format!("file-{index}.bin"));
            std::fs::write(&path, &payload).unwrap();
            let (status, headers, body) =
                http1_file_exchange(&base, &path, Method::GET, &[], Reply::default()).await;
            let expected_len = len.to_string();
            assert_eq!(status, StatusCode::OK, "размер {len}");
            assert_eq!(
                content_length(&headers),
                Some(expected_len.as_str()),
                "размер {len}"
            );
            assert!(
                headers.get(header::TRANSFER_ENCODING).is_none(),
                "размер {len}"
            );
            assert_eq!(body.as_slice(), payload.as_slice(), "размер {len}");
        }
    }

    #[tokio::test]
    async fn streamed_file_uses_64k_frames_and_keeps_h2_chunk_size() {
        let dir = tempfile::tempdir().unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let len = STREAM_FILE_CHUNK * 3 + 5;
        let payload = stream_pattern(len);
        let path = base.join("stream.bin");
        std::fs::write(&path, &payload).unwrap();
        let reply = Reply::default();
        let headers = HeaderMap::new();

        let response =
            file_response(&base, path.clone(), false, StatusCode::OK, &reply, &headers).await;
        let frames = collect_data_frames(response.into_body()).await;
        assert!(frames.iter().all(|frame| frame.len() <= STREAM_FILE_CHUNK));
        assert_eq!(
            frames.iter().map(Bytes::len).max(),
            Some(STREAM_FILE_CHUNK),
            "HTTP/1.1 должен читать порциями STREAM_FILE_CHUNK"
        );
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), len);

        let h2_chunk = 8 * 1024;
        let response = H2_CHUNK
            .scope(h2_chunk, async {
                file_response(&base, path.clone(), false, StatusCode::OK, &reply, &headers).await
            })
            .await;
        let frames = collect_data_frames(response.into_body()).await;
        assert!(frames.iter().all(|frame| frame.len() <= h2_chunk));
        assert_eq!(
            frames.iter().map(Bytes::len).max(),
            Some(h2_chunk),
            "HTTP/2 должен сохранять http2_chunk_size"
        );
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), len);
    }

    #[tokio::test]
    async fn small_file_cache_serves_replaced_body_and_missing_after_delete() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("hot.txt");
        std::fs::write(&file, b"OLD").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    small_file_cache_valid off;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"OLD");
        let etag = headers
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        assert!(!etag.is_empty());
        let (status, again, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"OLD");
        assert_eq!(
            again
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some(etag.as_str())
        );
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request("GET", "/hot.txt", &format!("If-None-Match: {etag}\r\n")),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        std::fs::write(&file, b"NEW-BODY").unwrap();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"NEW-BODY");
        std::fs::remove_file(&file).unwrap();
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn small_file_cache_keeps_disable_symlinks_reject() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("real.txt"), b"REAL").unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();
        let leak = root.join("leak.txt");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(secret.as_path(), leak.as_path()).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&secret, &leak).is_ok()
            }
        };
        if !linked {
            return;
        }
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    small_file_cache_valid off;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /on/ {{ alias "{root_text}/"; disable_symlinks on; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/real.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/leak.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(6).any(|w| w == b"SECRET"));
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/real.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn small_file_cache_default_window_refreshes_after_valid() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("hot.txt");
        std::fs::write(&file, b"OLD").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert_eq!(
            config.sites[0].reply.core.small_file_cache_valid,
            Some(std::time::Duration::from_millis(500))
        );
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"OLD");
        std::fs::write(&file, b"NEW-BODY").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"NEW-BODY");
        std::fs::remove_file(&file).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn small_file_cache_one_s_window_refreshes_after_valid() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("hot.txt");
        std::fs::write(&file, b"OLD").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    small_file_cache_valid 1s;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert_eq!(
            config.sites[0].reply.core.small_file_cache_valid,
            Some(std::time::Duration::from_secs(1))
        );
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"OLD");
        std::fs::write(&file, b"NEW-BODY").unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"NEW-BODY");
        std::fs::remove_file(&file).unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(1200)).await;
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn small_file_cache_default_window_rejects_symlink_after_valid() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let file = root.join("hot.txt");
        std::fs::write(&file, b"REAL").unwrap();
        let secret = dir.path().join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        disable_symlinks on;
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        std::fs::remove_file(&file).unwrap();
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(secret.as_path(), file.as_path()).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(&secret, &file).is_ok()
            }
        };
        if !linked {
            shutdown.cancel();
            serve.await.unwrap();
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(600)).await;
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/hot.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(6).any(|w| w == b"SECRET"));
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn h2_reads_files_in_64k_blocks_and_keeps_data_frame_chunk_size() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct ReadStats {
            calls: AtomicUsize,
            max_request: AtomicUsize,
        }

        struct StatsReader {
            data: Bytes,
            at: usize,
            stats: Arc<ReadStats>,
        }

        impl AsyncRead for StatsReader {
            fn poll_read(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &mut ReadBuf<'_>,
            ) -> Poll<io::Result<()>> {
                self.stats.calls.fetch_add(1, Ordering::Relaxed);
                self.stats
                    .max_request
                    .fetch_max(buf.remaining(), Ordering::Relaxed);
                let this = self.get_mut();
                let take = this.data.len().saturating_sub(this.at).min(buf.remaining());
                buf.put_slice(&this.data[this.at..this.at + take]);
                this.at += take;
                Poll::Ready(Ok(()))
            }
        }

        let len = STREAM_FILE_CHUNK * 3 + 5;
        let payload = stream_pattern(len);
        let stats = Arc::new(ReadStats {
            calls: AtomicUsize::new(0),
            max_request: AtomicUsize::new(0),
        });
        let h2_chunk = 8 * 1024;
        let reader = StatsReader {
            data: Bytes::from(payload.clone()),
            at: 0,
            stats: Arc::clone(&stats),
        };
        let frames = H2_CHUNK
            .scope(h2_chunk, async {
                let body = StreamBody::new(read_body(reader).map_ok(Frame::data)).boxed();
                collect_data_frames(body).await
            })
            .await;
        assert_eq!(
            stats.calls.load(Ordering::Relaxed),
            len.div_ceil(STREAM_FILE_CHUNK) + 1,
            "файл должен читаться блоками по 64 КиБ (плюс чтение в EOF)"
        );
        assert_eq!(
            stats.max_request.load(Ordering::Relaxed),
            STREAM_FILE_CHUNK,
            "буфер чтения должен быть не меньше 64 КиБ"
        );
        assert!(frames.iter().all(|frame| frame.len() <= h2_chunk));
        assert_eq!(frames.iter().map(Bytes::len).max(), Some(h2_chunk));
        let joined: Vec<u8> = frames
            .iter()
            .flat_map(|frame| frame.iter().copied())
            .collect();
        assert_eq!(joined, payload);

        let big_chunk = 128 * 1024;
        let stats = Arc::new(ReadStats {
            calls: AtomicUsize::new(0),
            max_request: AtomicUsize::new(0),
        });
        let reader = StatsReader {
            data: Bytes::from(payload.clone()),
            at: 0,
            stats: Arc::clone(&stats),
        };
        let frames = H2_CHUNK
            .scope(big_chunk, async {
                let body = StreamBody::new(read_body(reader).map_ok(Frame::data)).boxed();
                collect_data_frames(body).await
            })
            .await;
        assert_eq!(
            stats.calls.load(Ordering::Relaxed),
            len.div_ceil(big_chunk) + 1
        );
        assert_eq!(stats.max_request.load(Ordering::Relaxed), big_chunk);
        assert!(frames.iter().all(|frame| frame.len() <= big_chunk));
        assert_eq!(frames.iter().map(Bytes::len).max(), Some(big_chunk));
        assert_eq!(frames.iter().map(Bytes::len).sum::<usize>(), len);
    }

    #[tokio::test]
    async fn http1_head_ranges_and_static_gzip_are_preserved() {
        use std::io::{Read, Write};

        let dir = tempfile::tempdir().unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let len = 2 * 1024 * 1024 + 17;
        let payload = stream_pattern(len);
        let path = base.join("asset.bin");
        std::fs::write(&path, &payload).unwrap();

        let (status, headers, body) =
            http1_file_exchange(&base, &path, Method::HEAD, &[], Reply::default()).await;
        let expected_len = len.to_string();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(content_length(&headers), Some(expected_len.as_str()));
        assert!(body.is_empty(), "HEAD не должен присылать тело");

        let ranges = [
            (1_000usize, 1_000 + SMALL_FILE as usize - 1),
            (5_000usize, 5_000 + SMALL_FILE as usize),
        ];
        for (start, end) in ranges {
            let range = format!("bytes={start}-{end}");
            let (status, headers, body) = http1_file_exchange(
                &base,
                &path,
                Method::GET,
                &[("Range", range.as_str())],
                Reply::default(),
            )
            .await;
            let count = end - start + 1;
            let expected_count = count.to_string();
            assert_eq!(status, StatusCode::PARTIAL_CONTENT, "{range}");
            assert_eq!(
                content_length(&headers),
                Some(expected_count.as_str()),
                "{range}"
            );
            let expected_range = format!("bytes {start}-{end}/{len}");
            assert_eq!(
                headers
                    .get(header::CONTENT_RANGE)
                    .and_then(|value| value.to_str().ok()),
                Some(expected_range.as_str()),
                "{range}"
            );
            assert_eq!(body.as_slice(), &payload[start..=end], "{range}");
        }

        let plain = stream_pattern(256 * 1024 + 3);
        let plain_path = base.join("bundle.txt");
        std::fs::write(&plain_path, &plain).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        let gz = encoder.finish().unwrap();
        assert!(
            gz.len() as u64 > SMALL_FILE,
            "gzip-файл должен идти потоковым путём"
        );
        std::fs::write(base.join("bundle.txt.gz"), &gz).unwrap();
        let reply = Reply {
            gzip_static: GzipStatic::On,
            ..Reply::default()
        };
        let (status, headers, body) = http1_file_exchange(
            &base,
            &plain_path,
            Method::GET,
            &[("Accept-Encoding", "gzip")],
            reply,
        )
        .await;
        let expected_gz = gz.len().to_string();
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(content_length(&headers), Some(expected_gz.as_str()));
        assert_eq!(body, gz);
        let mut decoder = flate2::read::GzDecoder::new(body.as_slice());
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, plain);
    }

    // --- H3-путь и отложенный OTel-спан ---

    #[tokio::test]
    async fn h3_body_frame_loop_counts_data_and_completes_only_after_finish() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"hello "),
            TestFrame::Trailers,
            TestFrame::Data(b"world"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_body(response, fields, AccessMode::H3);

        // Как write_h3: BodyExt::frame() -> poll_frame, не-data кадры пропускаются,
        // цикл идёт до EOF.
        let mut sent = Vec::new();
        while let Some(next) = response.body_mut().frame().await {
            let frame = next.expect("тело без ошибок");
            let Ok(data) = frame.into_data() else {
                continue;
            };
            sent.push(data);
        }
        assert_eq!(
            sent,
            vec![Bytes::from_static(b"hello "), Bytes::from_static(b"world")]
        );
        assert!(
            capture.events().is_empty(),
            "H3 complete пишется только после finish()"
        );
        response.body_mut().finish(AccessOutcome::Complete);
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "11");
        assert_eq!(field(&event, "outcome"), "complete");
        assert_eq!(field(&event, "path"), "/stream");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[tokio::test]
    async fn h3_body_error_logs_error_once_with_partial_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let body: RespBody = TestBody::new([
            TestFrame::Data(b"abc"),
            TestFrame::Error,
            TestFrame::Data(b"ignored"),
        ])
        .boxed();
        let (response, fields) = test_access_response(StatusCode::OK, Method::GET, body);
        let mut response = access_body(response, fields, AccessMode::H3);

        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(capture.events().is_empty());
        let error = response.body_mut().frame().await.unwrap().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Other);
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "error");
        drop(response);
        assert_eq!(capture.events().len(), 1);
    }

    #[tokio::test]
    async fn h3_drop_before_finish_is_aborted_even_after_last_full_body_frame() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (response, fields) =
            test_access_response(StatusCode::OK, Method::GET, full_resp(b"abc"));
        let mut response = access_body(response, fields, AccessMode::H3);

        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(
            capture.events().is_empty(),
            "H3 не должен считать is_end_stream/size_hint завершением до FIN"
        );
        // send_data/finish упали или задачу отменили: Drop без finish() => aborted.
        drop(response);
        let event = capture.one();
        assert_eq!(field(&event, "bytes_sent"), "3");
        assert_eq!(field(&event, "outcome"), "aborted");
    }

    #[tokio::test]
    async fn h3_empty_bodies_and_head_complete_after_finish() {
        let cases = [
            (Method::HEAD, StatusCode::OK, empty_body(), Some("3")),
            (Method::GET, StatusCode::NO_CONTENT, empty_body(), None),
            (Method::GET, StatusCode::NOT_MODIFIED, empty_body(), None),
            (Method::GET, StatusCode::OK, empty_body(), None),
        ];
        for (method, status, body, length) in cases {
            let capture = AccessCapture::default();
            let guard = tracing::subscriber::set_default(capture.clone());
            let mut response = Response::builder().status(status).body(body).unwrap();
            if let Some(length) = length {
                response.headers_mut().insert(
                    header::CONTENT_LENGTH,
                    header::HeaderValue::from_static(length),
                );
            }
            let fields = test_access_fields(method, status);
            let mut response = access_body(response, fields, AccessMode::H3);
            assert!(response.body_mut().frame().await.is_none(), "{status}");
            assert!(
                capture.events().is_empty(),
                "H3 пишет complete только после finish(): {status}"
            );
            response.body_mut().finish(AccessOutcome::Complete);
            drop(guard);
            let event = capture.one();
            assert_eq!(field(&event, "outcome"), "complete", "{status}");
            assert_eq!(field(&event, "bytes_sent"), "0", "{status}");
        }
    }

    fn trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
        capture
            .lock()
            .unwrap()
            .iter()
            .flat_map(|batch| batch.spans.iter().cloned())
            .collect()
    }

    fn trace_i64(span: &trace::SpanData, key: &str) -> Option<i64> {
        span.attributes.iter().find_map(|attribute| {
            match (attribute.key == key, &attribute.value) {
                (true, trace::AttributeValue::Int(value)) => Some(*value),
                _ => None,
            }
        })
    }

    #[test]
    fn access_body_finishes_trace_root_with_final_status_bytes_and_ids() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"abc"), TestFrame::Data(b"xy")]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::CREATED, Method::POST, body);
        fields.trace_root = Some(root);
        let mut response = access_logged(response, fields);

        assert!(trace_spans(&trace_capture).is_empty());
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(
            trace_spans(&trace_capture).is_empty(),
            "root не должен завершаться до конца тела"
        );
        assert!(next_frame(&mut response).is_none());

        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), context.trace_id_hex());
        assert_eq!(field(&event, "span_id"), context.span_id_hex());
        assert_eq!(field(&event, "outcome"), "complete");
        assert_eq!(field(&event, "bytes_sent"), "5");
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        let span = &spans[0];
        assert_eq!(span.name, "http.request");
        assert_eq!(span.outcome, "complete");
        assert_eq!(span.parent_span_id, None);
        assert_eq!(span.trace_id, context.trace_id);
        assert_eq!(span.span_id, context.span_id);
        assert_eq!(trace_i64(span, "request_id"), Some(7));
        assert_eq!(trace_i64(span, "http.response.status_code"), Some(201));
        assert_eq!(trace_i64(span, "bytes_sent"), Some(5));
    }

    #[test]
    fn access_body_finishes_trace_root_once_on_error() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let body: RespBody = TestBody::new([TestFrame::Data(b"xy"), TestFrame::Error]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        let mut response = access_logged(response, fields);
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(next_frame(&mut response).unwrap().is_err());
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].outcome, "error");
        assert_eq!(trace_i64(&spans[0], "bytes_sent"), Some(2));
        drop(response);
        assert_eq!(trace_spans(&trace_capture).len(), 1);
    }

    #[test]
    fn access_body_finishes_trace_root_once_on_aborted_drop() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let body: RespBody = TestBody::new([TestFrame::Data(b"xy"), TestFrame::Pending]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        let mut response = access_logged(response, fields);
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(trace_spans(&trace_capture).is_empty());
        drop(response);
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].outcome, "aborted");
        assert_eq!(trace_i64(&spans[0], "bytes_sent"), Some(2));
    }

    #[tokio::test]
    async fn h3_access_body_finishes_trace_root_only_after_explicit_finish() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let body: RespBody = TestBody::new([TestFrame::Data(b"abc")]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        let mut response = access_body(response, fields, AccessMode::H3);
        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(response.body_mut().frame().await.is_none());
        assert!(
            trace_spans(&trace_capture).is_empty(),
            "H3 не закрывает root до успешного FIN"
        );
        response.body_mut().finish(AccessOutcome::Complete);
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1);
        assert_eq!(spans[0].outcome, "complete");
        assert_eq!(trace_i64(&spans[0], "bytes_sent"), Some(3));
        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), context.trace_id_hex());
        assert_eq!(field(&event, "span_id"), context.span_id_hex());
        drop(response);
        assert_eq!(trace_spans(&trace_capture).len(), 1);
    }

    #[test]
    fn access_body_finishes_static_stream_with_same_outcome_and_bytes() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let child = root.start_child("static.stream", trace::SpanKind::Internal);
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"abc"), TestFrame::Data(b"xy")]).boxed();
        let (response, mut fields) = test_access_response(StatusCode::OK, Method::GET, body);
        fields.trace_root = Some(root);
        fields.static_stream = Some(child);
        let mut response = access_logged(response, fields);
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(next_frame(&mut response)
            .unwrap()
            .unwrap()
            .into_data()
            .is_ok());
        assert!(trace_spans(&trace_capture).is_empty());
        assert!(next_frame(&mut response).is_none());
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 2);
        let root_span = spans
            .iter()
            .find(|span| span.name == "http.request")
            .unwrap();
        let stream_span = spans
            .iter()
            .find(|span| span.name == "static.stream")
            .unwrap();
        assert_eq!(stream_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(stream_span.trace_id, context.trace_id);
        assert_eq!(stream_span.outcome, "complete");
        assert_eq!(trace_i64(stream_span, "bytes_sent"), Some(5));
    }

    #[test]
    fn access_log_omits_trace_ids_as_empty_without_a_recording_root() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        drop(access_logged(
            Response::new(empty_body()),
            test_access_fields(Method::GET, StatusCode::OK),
        ));
        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), "");
        assert_eq!(field(&event, "span_id"), "");
    }

    #[test]
    fn incoming_traceparent_parser_accepts_only_one_valid_header() {
        const VALID: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        let mut headers = HeaderMap::new();
        headers.insert("traceparent", header::HeaderValue::from_static(VALID));
        let parent = parse_incoming_parent(&headers).expect("валидный traceparent");
        assert_eq!(parent.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(parent.span_id_hex(), "00f067aa0ba902b7");
        assert!(!parent.is_recording());

        headers.append("traceparent", header::HeaderValue::from_static(VALID));
        assert!(parse_incoming_parent(&headers).is_none());

        let invalid = [
            "00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01",
            "00-00000000000000000000000000000000-00f067aa0ba902b7-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0",
        ];
        for value in invalid {
            let mut headers = HeaderMap::new();
            headers.insert("traceparent", header::HeaderValue::from_static(value));
            assert!(parse_incoming_parent(&headers).is_none(), "{value}");
        }
    }

    #[test]
    fn http_request_span_uses_tls_parent_unless_traceparent() {
        let (handshake, _capture) =
            trace::build_test_root("tls.handshake", 0, None, true, 1_000, 8);
        let tls_parent = handshake.context();
        handshake.finish_with("complete");
        assert_ne!(tls_parent.trace_id, [0; 16]);

        let linked = http_request_context(None, Some(tls_parent.clone()));
        assert_eq!(linked.trace_id, tls_parent.trace_id);
        assert_eq!(linked.parent_span_id, Some(tls_parent.span_id));

        let mut traced = Request::builder().uri("/").body(()).unwrap();
        traced.headers_mut().insert(
            "traceparent",
            header::HeaderValue::from_static(
                "00-11111111111111111111111111111111-2222222222222222-01",
            ),
        );
        let incoming = parse_incoming_parent(traced.headers()).unwrap();
        let linked = http_request_context(Some(incoming.clone()), Some(tls_parent.clone()));
        assert_eq!(linked.trace_id, incoming.trace_id);
        assert_eq!(linked.parent_span_id, Some(incoming.span_id));
        assert_ne!(linked.trace_id, tls_parent.trace_id);

        let zero = trace::TraceContext::disabled();
        assert_eq!(zero.trace_id, [0; 16]);
        let linked = http_request_context(None, Some(zero));
        assert_ne!(linked.trace_id, [0; 16]);
        assert!(linked.parent_span_id.is_none());
    }

    /// Пока сбор выключен, `start_root_with_remote` не выдаёт идентификаторы.
    /// Выбор родителя проверяется через `choose_http_parent`, а связь
    /// идентификаторов — тем же `build_test_root_remote`, что пишет корень.
    fn http_request_context(
        incoming: Option<trace::TraceContext>,
        tls_parent: Option<trace::TraceContext>,
    ) -> trace::TraceContext {
        let parent = choose_http_parent(incoming, tls_parent);
        let (span, _capture) = trace::build_test_root_remote(
            "http.request",
            1,
            parent,
            trace::RemoteState::default(),
            true,
            1_000,
            8,
        );
        span.context()
    }

    #[test]
    fn access_log_prints_trace_ids_for_valid_non_recording_root() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) = trace::build_test_root_tail(
            "http.request",
            7,
            None,
            false,
            1_000,
            8,
            trace::TraceTail::Off,
        );
        assert!(!root.is_recording(), "tail=off unsampled root не пишется");
        let context = root.context();
        assert!(context.is_valid());
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.trace_root = Some(root);
        drop(access_logged(Response::new(empty_body()), fields));
        let event = capture.one();
        assert_eq!(field(&event, "trace_id"), context.trace_id_hex());
        assert_eq!(field(&event, "span_id"), context.span_id_hex());
        assert!(
            trace_capture.lock().unwrap().is_empty(),
            "не-recording root не должен экспортироваться"
        );
    }

    #[test]
    fn incoming_trace_state_parser_keeps_valid_and_drops_invalid() {
        let mut headers = HeaderMap::new();
        headers.insert(
            "tracestate",
            header::HeaderValue::from_static("rojo=1, congo=2"),
        );
        headers.insert(
            "baggage",
            header::HeaderValue::from_static("userId=alice%20smith;prop=1, serverNode=DF%2028"),
        );
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), Some("rojo=1,congo=2"));
        assert_eq!(
            state.baggage(),
            Some("userId=alice%20smith;prop=1,serverNode=DF%2028")
        );

        // Повторяющиеся заголовки-списки объединяются через запятую.
        let mut headers = HeaderMap::new();
        headers.append("tracestate", header::HeaderValue::from_static("rojo=1"));
        headers.append("tracestate", header::HeaderValue::from_static("congo=2"));
        headers.append("baggage", header::HeaderValue::from_static("a=b"));
        headers.append("baggage", header::HeaderValue::from_static("c=d%20e"));
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), Some("rojo=1,congo=2"));
        assert_eq!(state.baggage(), Some("a=b,c=d%20e"));

        // Невалидный заголовок игнорируется целиком, второй остаётся.
        let mut headers = HeaderMap::new();
        headers.insert("tracestate", header::HeaderValue::from_static("Bad=1"));
        headers.insert(
            "baggage",
            header::HeaderValue::from_static("userId=alice%20smith"),
        );
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), None);
        assert_eq!(state.baggage(), Some("userId=alice%20smith"));
        let mut headers = HeaderMap::new();
        headers.insert("tracestate", header::HeaderValue::from_static("rojo=1"));
        headers.insert("baggage", header::HeaderValue::from_static("userId=%ZZ"));
        let state = incoming_state(&headers);
        assert_eq!(state.tracestate(), Some("rojo=1"));
        assert_eq!(state.baggage(), None);

        // Слишком длинные заголовки отбрасываются до валидации/копирования.
        let mut headers = HeaderMap::new();
        let long_state = format!("a={}", "b".repeat(512));
        assert!(long_state.len() > 512);
        headers.insert(
            "tracestate",
            header::HeaderValue::from_str(&long_state).unwrap(),
        );
        let long_baggage = format!("a={}", "b".repeat(4096));
        assert!(long_baggage.len() > 4096);
        headers.insert(
            "baggage",
            header::HeaderValue::from_str(&long_baggage).unwrap(),
        );
        assert!(incoming_state(&headers).is_empty());

        let mut headers = HeaderMap::new();
        headers.insert("tracestate", header::HeaderValue::from_static(""));
        headers.insert("baggage", header::HeaderValue::from_static(""));
        assert!(incoming_state(&headers).is_empty());
    }

    #[tokio::test]
    async fn in_context_parents_http_children_under_the_root() {
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        trace::in_context(context, async {
            let mut child = trace::start_child("http.limits", trace::SpanKind::Internal);
            child.set_i64("limit.max_body", 10);
            child.finish();
        })
        .await;
        root.finish_with("complete");
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 2);
        let root_span = spans
            .iter()
            .find(|span| span.name == "http.request")
            .unwrap();
        let child_span = spans
            .iter()
            .find(|span| span.name == "http.limits")
            .unwrap();
        assert_eq!(child_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(child_span.trace_id, root_span.trace_id);
        assert_eq!(child_span.outcome, "complete");
        assert_eq!(trace_i64(child_span, "limit.max_body"), Some(10));
    }

    #[test]
    fn root_auxiliary_formatters_are_bounded() {
        assert_eq!(protocol_version(Version::HTTP_10), "1.0");
        assert_eq!(protocol_version(Version::HTTP_11), "1.1");
        assert_eq!(protocol_version(Version::HTTP_2), "2");
        assert_eq!(protocol_version(Version::HTTP_3), "3");
        assert!(safe_server_name("example.com"));
        assert!(safe_server_name("::1"));
        assert!(!safe_server_name("bad host"));
        assert!(!safe_server_name("bad\r\nhost"));
    }

    #[tokio::test]
    async fn file_response_static_stream_slot_reaches_access_body() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("slot.txt");
        tokio::fs::write(&file, b"hello").await.unwrap();
        let base = tokio::fs::canonicalize(dir.path()).await.unwrap();
        let file = base.join("slot.txt");
        let (root, trace_capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 8);
        let context = root.context();
        let reply = Reply::default();
        let request_headers = HeaderMap::new();
        let (response, child) = trace::in_context(context, async move {
            let mut response =
                file_response(&base, file, false, StatusCode::OK, &reply, &request_headers).await;
            let child = take_static_stream(&mut response);
            (response, child)
        })
        .await;
        let child = child.expect("file_response должен прикрепить static.stream");
        assert!(trace_spans(&trace_capture).is_empty());
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.trace_root = Some(root);
        fields.static_stream = Some(child);
        let mut tracked = access_logged(response, fields);
        loop {
            match next_frame(&mut tracked) {
                Some(Ok(_)) => {}
                Some(Err(error)) => panic!("тело файла: {error}"),
                None => break,
            }
        }
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 3);
        let root_span = spans
            .iter()
            .find(|span| span.name == "http.request")
            .unwrap();
        let verify_span = spans
            .iter()
            .find(|span| span.name == "static.verify")
            .unwrap();
        let stream_span = spans
            .iter()
            .find(|span| span.name == "static.stream")
            .unwrap();
        assert_eq!(verify_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(stream_span.parent_span_id, Some(root_span.span_id));
        assert_eq!(stream_span.outcome, "complete");
        assert_eq!(trace_i64(stream_span, "bytes_sent"), Some(5));
        assert_eq!(trace_i64(stream_span, "file.size"), Some(5));
        assert_eq!(trace_i64(root_span, "bytes_sent"), Some(5));
        assert_eq!(trace_i64(root_span, "http.response.status_code"), Some(200));
    }

    #[test]
    fn access_body_tail_keeps_unsampled_5xx_root_with_complete_outcome() {
        let capture = AccessCapture::default();
        let _guard = tracing::subscriber::set_default(capture.clone());
        let (root, trace_capture) =
            trace::build_test_root("http.request", 7, None, false, 1_000, 8);
        let mut fields = test_access_fields(Method::GET, StatusCode::BAD_GATEWAY);
        fields.trace_root = Some(root);
        let response = Response::builder()
            .status(StatusCode::BAD_GATEWAY)
            .body(empty_body())
            .unwrap();
        drop(access_logged(response, fields));
        let event = capture.one();
        assert_eq!(field(&event, "outcome"), "complete");
        let spans = trace_spans(&trace_capture);
        assert_eq!(spans.len(), 1, "unsampled 5xx должен сохраняться tail");
        assert_eq!(spans[0].outcome, "complete");
        assert_eq!(trace_i64(&spans[0], "http.response.status_code"), Some(502));
    }

    fn trace_text<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
        span.attributes.iter().find_map(|attribute| {
            match (attribute.key == key, &attribute.value) {
                (true, trace::AttributeValue::Str(value)) => Some(value.as_str()),
                _ => None,
            }
        })
    }

    fn trace_flag(span: &trace::SpanData, key: &str) -> Option<bool> {
        span.attributes.iter().find_map(|attribute| {
            match (attribute.key == key, &attribute.value) {
                (true, trace::AttributeValue::Bool(value)) => Some(*value),
                _ => None,
            }
        })
    }

    fn span_by_name<'a>(spans: &'a [trace::SpanData], name: &str) -> Option<&'a trace::SpanData> {
        spans.iter().find(|span| span.name == name)
    }

    fn access_check_under_root(spans: &[trace::SpanData]) -> &trace::SpanData {
        let root = spans
            .iter()
            .find(|span| span.name == "http.request")
            .expect("http.request root");
        spans
            .iter()
            .find(|span| span.name == "access.check" && span.parent_span_id == Some(root.span_id))
            .expect("access.check под http.request")
    }

    fn span_text_contains(spans: &[trace::SpanData], needle: &str) -> bool {
        spans.iter().any(|span| {
            span.attributes
                .iter()
                .any(|attribute| match &attribute.value {
                    trace::AttributeValue::Str(value) => value.contains(needle),
                    _ => false,
                })
        })
    }

    async fn trace_screen(
        access: &crate::access::Access,
        sites: &[Site],
        peer: SocketAddr,
        headers: &HeaderMap,
    ) -> (Option<(StatusCode, Option<String>)>, Vec<trace::SpanData>) {
        let (root, capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 64);
        let context = root.context();
        let live = extra::Live::new();
        let http_vars = HttpVars::default();
        let gate = Gate {
            sites,
            max_body: 1 << 20,
            max_response_body: 1 << 20,
            max_header: 64 * 1024,
            live: &live,
            https: false,
            http_vars: &http_vars,
        };
        let screened = trace::in_context(context, screen(access, peer, headers, gate, true)).await;
        let Screened { guard, stop, .. } = screened;
        drop(guard);
        root.finish();
        (stop, trace_spans(&capture))
    }

    fn basic_auth_fixture(realm: &str, user: &str, password: &str) -> crate::access::BasicAuth {
        crate::access::BasicAuth {
            realm: realm.to_string(),
            users: Arc::new(vec![crate::access::BasicUser::sha1(user, password)]),
        }
    }

    fn req_limit_access(
        rate: i64,
        burst: u32,
        nodelay: bool,
        status: u16,
    ) -> crate::access::Access {
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_req("requests".to_string(), key, 1024, rate);
        let zone = zones.req("requests").unwrap();
        crate::access::Access {
            req: vec![crate::access::ReqLimit {
                zone,
                burst,
                nodelay,
                delay: 0,
            }],
            req_status: status,
            ..crate::access::Access::default()
        }
    }

    fn auth_request_config(backend: SocketAddr) -> String {
        format!(
            "events {{ worker_connections 64; }}\n\
             http {{\n\
             proxy_connect_timeout 1s;\n\
             proxy_read_timeout 1s;\n\
             proxy_send_timeout 1s;\n\
             server {{\n\
             listen 127.0.0.1:0;\n\
             server_name app.test;\n\
             location / {{\n\
             root .;\n\
             auth_request /auth?canary=auth-request-uri-canary;\n\
             }}\n\
             location = /auth {{\n\
             proxy_pass http://{backend};\n\
             }}\n\
             }}\n\
             }}\n"
        )
    }

    fn auth_request_fixture(
        backend: SocketAddr,
    ) -> (
        tempfile::TempDir,
        crate::config::Config,
        crate::access::Access,
    ) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, auth_request_config(backend)).unwrap();
        let config = crate::config::load(&path).unwrap();
        let access = config.sites[0]
            .locations
            .iter()
            .find(|location| location.access.auth_request.is_some())
            .expect("location с auth_request")
            .access
            .clone();
        (dir, config, access)
    }

    fn auth_request_headers() -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, header::HeaderValue::from_static("app.test"));
        headers.insert(
            header::AUTHORIZATION,
            header::HeaderValue::from_static("Basic Y2FuYXJ5LWF1dGgtaGVhZGVy"),
        );
        headers.insert(
            header::COOKIE,
            header::HeaderValue::from_static("session=auth-cookie-canary"),
        );
        headers
    }

    async fn auth_backend(reply: &'static str) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                let _ = socket.write_all(reply.as_bytes()).await;
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn access_check_traces_ip_rule_allow_and_deny_without_client_data() {
        let headers = HeaderMap::new();
        let peer: SocketAddr = "203.0.113.9:4242".parse().unwrap();

        let allow = crate::access::Access {
            rules: vec![crate::access::Rule {
                allow: true,
                target: crate::access::Target::All,
            }],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&allow, &[], peer, &headers).await;
        assert!(stop.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("ip_rules"));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_i64(check, "wait_ms"), Some(0));
        assert_eq!(trace_i64(check, "http.response.status_code"), None);
        assert_eq!(trace_flag(check, "error"), None);
        assert!(span_by_name(&spans, "access.limit_conn").is_none());
        assert!(span_by_name(&spans, "access.limit_req").is_none());
        assert!(span_by_name(&spans, "access.auth_request").is_none());

        let deny = crate::access::Access {
            rules: vec![crate::access::Rule {
                allow: false,
                target: crate::access::Target::All,
            }],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&deny, &[], peer, &headers).await;
        let (status, realm) = stop.expect("deny all должен остановить доступ");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("ip_rules"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(403));
        assert_eq!(check.outcome, "complete", "403 — решение deny, не ошибка");
        assert_eq!(trace_flag(check, "error"), None);
        assert_eq!(trace_text(check, "error.kind"), None);
        assert!(!span_text_contains(&spans, "203.0.113.9"));
    }

    #[tokio::test]
    async fn access_check_basic_challenge_and_pass_hide_credentials() {
        let access = crate::access::Access {
            basic: Some(basic_auth_fixture(
                "Restricted Realm",
                "canary-user",
                "canary-pass",
            )),
            ..crate::access::Access::default()
        };
        let peer: SocketAddr = "198.51.100.7:5555".parse().unwrap();
        let token = "Y2FuYXJ5LXVzZXI6Y2FuYXJ5LXBhc3M=";
        let cookie = "session=basic-cookie-canary";
        let with_headers = |authorization: Option<String>| {
            let mut headers = HeaderMap::new();
            if let Some(value) = authorization {
                headers.insert(
                    header::AUTHORIZATION,
                    header::HeaderValue::from_str(&value).unwrap(),
                );
            }
            headers.insert(header::COOKIE, header::HeaderValue::from_static(cookie));
            headers
        };

        let headers = with_headers(None);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        let (status, realm) = stop.expect("без Authorization должен быть challenge");
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(realm.as_deref(), Some("Restricted Realm"));
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("challenge"));
        assert_eq!(trace_text(check, "reason"), Some("basic"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(401));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);
        for secret in [
            "canary-user",
            "canary-pass",
            token,
            cookie,
            "Restricted Realm",
        ] {
            assert!(
                !span_text_contains(&spans, secret),
                "секрет в атрибутах: {secret}"
            );
        }

        let headers = with_headers(Some(format!("Basic {token}")));
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "верный Basic должен пропустить");
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("basic"));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);
        for secret in [
            "canary-user",
            "canary-pass",
            token,
            cookie,
            "Authorization",
            "Basic ",
        ] {
            assert!(
                !span_text_contains(&spans, secret),
                "секрет в атрибутах: {secret}"
            );
        }
    }

    #[tokio::test]
    async fn access_check_conn_limit_reports_limit_decision_and_recovers() {
        let peer: SocketAddr = "192.0.2.10:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("conn_zone".to_string(), key, 1024);
        let zone = zones.conn("conn_zone").unwrap();
        let client_key = peer.ip().to_string();
        let access = crate::access::Access {
            conn: vec![crate::access::ConnLimit {
                zone: zone.clone(),
                limit: 1,
            }],
            ..crate::access::Access::default()
        };
        assert_eq!(zone.active(&client_key), 0);
        let held =
            crate::access::acquire_conn(&access, peer.ip(), std::slice::from_ref(&client_key))
                .unwrap();
        assert!(!held.is_empty());
        assert_eq!(zone.active(&client_key), 1);

        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        let (status, realm) = stop.expect("лимит соединений должен остановить");
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("limit_conn"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(503));
        assert_eq!(check.outcome, "error");
        assert_eq!(trace_flag(check, "error"), Some(true));
        assert_eq!(trace_text(check, "error.kind"), Some("limit"));
        assert_eq!(trace_i64(check, "wait_ms"), Some(0));

        let limit = span_by_name(&spans, "access.limit_conn").expect("access.limit_conn");
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "acquired"), Some(false));
        assert_eq!(trace_i64(limit, "wait_ms"), Some(0));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(1));
        assert_eq!(trace_i64(limit, "limit.max"), Some(1));
        assert_eq!(trace_i64(limit, "limit.active"), Some(1));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "error");
        assert_eq!(trace_text(limit, "error.kind"), Some("limit"));
        assert_eq!(trace_i64(limit, "http.response.status_code"), Some(503));
        assert!(span_by_name(&spans, "access.limit_req").is_none());
        assert!(!span_text_contains(&spans, "192.0.2.10"));
        assert!(!span_text_contains(&spans, "conn_zone"));

        drop(held);
        assert_eq!(zone.active(&client_key), 0);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(
            stop.is_none(),
            "после освобождения слота доступ должен вернуться"
        );
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("none"));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);
        let limit = span_by_name(&spans, "access.limit_conn").unwrap();
        assert_eq!(trace_flag(limit, "acquired"), Some(true));
        assert_eq!(trace_i64(limit, "limit.active"), Some(1));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "complete");
        assert_eq!(trace_text(limit, "error.kind"), None);
        assert_eq!(
            zone.active(&client_key),
            0,
            "trace_screen отпускает SlotGuard после проверки"
        );
    }

    #[tokio::test]
    async fn access_check_conn_limit_active_counts_concurrent_slots() {
        let peer: SocketAddr = "192.0.2.11:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("conn_text_zone".to_string(), key, 1024);
        let zone = zones.conn("conn_text_zone").unwrap();
        let client_key = peer.ip().to_string();
        let access = crate::access::Access {
            conn: vec![crate::access::ConnLimit {
                zone: zone.clone(),
                limit: 2,
            }],
            ..crate::access::Access::default()
        };
        let first =
            crate::access::acquire_conn(&access, peer.ip(), std::slice::from_ref(&client_key))
                .unwrap();
        assert_eq!(zone.active(&client_key), 1);
        let second =
            crate::access::acquire_conn(&access, peer.ip(), std::slice::from_ref(&client_key))
                .unwrap();
        assert_eq!(zone.active(&client_key), 2);

        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_some(), "оба слота заняты — отказ");
        let limit = span_by_name(&spans, "access.limit_conn").unwrap();
        assert_eq!(trace_flag(limit, "acquired"), Some(false));
        assert_eq!(trace_i64(limit, "limit.active"), Some(2));
        assert_eq!(trace_i64(limit, "limit.max"), Some(2));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "error");
        assert_eq!(trace_text(limit, "error.kind"), Some("limit"));
        assert_eq!(zone.active(&client_key), 2, "отказ не меняет счётчик");

        drop(second);
        assert_eq!(zone.active(&client_key), 1);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "один слот свободен");
        let limit = span_by_name(&spans, "access.limit_conn").unwrap();
        assert_eq!(trace_flag(limit, "acquired"), Some(true));
        assert_eq!(trace_i64(limit, "limit.active"), Some(2));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(zone.active(&client_key), 1, "guard отпущен после проверки");

        drop(first);
        assert_eq!(zone.active(&client_key), 0);
        assert!(!span_text_contains(&spans, "192.0.2.11"));
        assert!(!span_text_contains(&spans, "conn_text_zone"));
    }

    #[tokio::test]
    async fn access_check_req_limit_allows_delays_and_reports_excess() {
        let peer: SocketAddr = "192.0.2.20:1234".parse().unwrap();
        let client = peer.ip();
        let headers = HeaderMap::new();

        let access = req_limit_access(10_000, 1, false, 429);
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "первый запрос проходит без задержки");
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        assert_eq!(trace_text(check, "reason"), Some("none"));
        assert_eq!(trace_i64(check, "wait_ms"), Some(0));
        let limit = span_by_name(&spans, "access.limit_req").expect("access.limit_req");
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "allowed"), Some(true));
        assert_eq!(trace_flag(limit, "delayed"), Some(false));
        assert_eq!(trace_flag(limit, "excess"), Some(false));
        assert_eq!(trace_i64(limit, "wait_ms"), Some(0));
        assert_eq!(limit.outcome, "complete");
        assert_eq!(trace_i64(limit, "limit.burst"), Some(1));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(1));
        assert_eq!(trace_i64(limit, "limit.rate"), Some(10_000));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(trace_flag(limit, "limit.dry_run"), Some(false));

        // charge_req планирует паузу; screen обязан дождаться её и только потом allow.
        let access = req_limit_access(10_000, 1, false, 429);
        let charged = crate::access::charge_req(&access, client, &[client.to_string()]).unwrap();
        assert!(charged.is_empty(), "первый вызов создаёт слот без паузы");
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("allow"));
        let waited = trace_i64(check, "wait_ms").unwrap();
        assert!(waited > 0, "ожидание должно попасть в wait_ms");
        let limit = span_by_name(&spans, "access.limit_req").unwrap();
        assert_eq!(trace_flag(limit, "allowed"), Some(true));
        assert_eq!(trace_flag(limit, "delayed"), Some(true));
        assert_eq!(trace_flag(limit, "excess"), Some(false));
        assert_eq!(trace_i64(limit, "wait_ms"), Some(waited));
        assert_eq!(trace_i64(limit, "limit.rate"), Some(10_000));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert_eq!(limit.outcome, "complete");
        assert!(limit.duration_ms >= u64::try_from(waited).unwrap());

        // Превышение burst: decision deny/limit + error.kind limit на обоих спанах.
        let access = req_limit_access(1_000, 0, false, 429);
        let (stop, _spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none(), "первый запрос без задержки");
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        let (status, realm) = stop.expect("превышение limit_req должно остановить");
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("limit_req"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(429));
        assert_eq!(check.outcome, "error");
        assert_eq!(trace_flag(check, "error"), Some(true));
        assert_eq!(trace_text(check, "error.kind"), Some("limit"));
        let limit = span_by_name(&spans, "access.limit_req").unwrap();
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "allowed"), Some(false));
        assert_eq!(trace_flag(limit, "delayed"), Some(false));
        assert_eq!(trace_flag(limit, "excess"), Some(true));
        assert_eq!(limit.outcome, "error");
        assert_eq!(trace_text(limit, "error.kind"), Some("limit"));
        assert_eq!(trace_i64(limit, "http.response.status_code"), Some(429));
        assert_eq!(trace_i64(limit, "limit.rate"), Some(1_000));
        assert_eq!(trace_text(limit, "limit.key_kind"), Some("text"));
        assert!(span_by_name(&spans, "access.limit_conn").is_none());
        assert!(!span_text_contains(&spans, "192.0.2.20"));
    }

    #[tokio::test]
    async fn access_check_multi_zone_conn_limit_writes_only_zone_count() {
        let peer: SocketAddr = "192.0.2.12:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("conn_a".to_string(), key.clone(), 1024);
        zones.insert_conn("conn_b".to_string(), key, 1024);
        let access = crate::access::Access {
            conn: vec![
                crate::access::ConnLimit {
                    zone: zones.conn("conn_a").unwrap(),
                    limit: 8,
                },
                crate::access::ConnLimit {
                    zone: zones.conn("conn_b").unwrap(),
                    limit: 8,
                },
            ],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none());
        let limit = span_by_name(&spans, "access.limit_conn").expect("access.limit_conn");
        assert_eq!(trace_flag(limit, "acquired"), Some(true));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(2));
        assert_eq!(trace_i64(limit, "limit.max"), None);
        assert_eq!(trace_i64(limit, "limit.declared"), None);
        assert_eq!(trace_i64(limit, "limit.active"), None);
        assert_eq!(trace_text(limit, "limit.key_kind"), None);
        assert!(!span_text_contains(&spans, "192.0.2.12"));
        assert!(!span_text_contains(&spans, "conn_a"));
        assert!(!span_text_contains(&spans, "conn_b"));
    }

    #[tokio::test]
    async fn access_check_multi_zone_req_limit_writes_only_zone_count() {
        let peer: SocketAddr = "192.0.2.21:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let mut zones = crate::access::Zones::default();
        let key =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_req("req_a".to_string(), key.clone(), 1024, 10_000);
        zones.insert_req("req_b".to_string(), key, 1024, 10_000);
        let access = crate::access::Access {
            req: vec![
                crate::access::ReqLimit {
                    zone: zones.req("req_a").unwrap(),
                    burst: 1,
                    nodelay: false,
                    delay: 0,
                },
                crate::access::ReqLimit {
                    zone: zones.req("req_b").unwrap(),
                    burst: 1,
                    nodelay: false,
                    delay: 0,
                },
            ],
            ..crate::access::Access::default()
        };
        let (stop, spans) = trace_screen(&access, &[], peer, &headers).await;
        assert!(stop.is_none());
        let limit = span_by_name(&spans, "access.limit_req").expect("access.limit_req");
        assert_eq!(trace_flag(limit, "allowed"), Some(true));
        assert_eq!(trace_i64(limit, "limit.zones"), Some(2));
        assert_eq!(trace_i64(limit, "limit.burst"), None);
        assert_eq!(trace_flag(limit, "limit.nodelay"), None);
        assert_eq!(trace_i64(limit, "limit.declared"), None);
        assert_eq!(trace_i64(limit, "limit.rate"), None);
        assert_eq!(trace_text(limit, "limit.key_kind"), None);
        assert!(!span_text_contains(&spans, "192.0.2.21"));
        assert!(!span_text_contains(&spans, "req_a"));
        assert!(!span_text_contains(&spans, "req_b"));
    }

    #[tokio::test]
    async fn access_check_and_req_limit_are_aborted_when_wait_is_cancelled() {
        let peer: SocketAddr = "192.0.2.40:1234".parse().unwrap();
        let headers = HeaderMap::new();
        let access = req_limit_access(1_000, 1, false, 429);
        let charged =
            crate::access::charge_req(&access, peer.ip(), &[peer.ip().to_string()]).unwrap();
        assert!(charged.is_empty());

        let (root, capture) = trace::build_test_root("http.request", 7, None, true, 1_000, 64);
        let context = root.context();
        let live = extra::Live::new();
        let http_vars = HttpVars::default();
        let gate = Gate {
            sites: &[],
            max_body: 1 << 20,
            max_response_body: 1 << 20,
            max_header: 64 * 1024,
            live: &live,
            https: false,
            http_vars: &http_vars,
        };
        let mut fut = Box::pin(trace::in_context(
            context,
            screen(&access, peer, &headers, gate, true),
        ));
        let timed = tokio::time::timeout(Duration::from_millis(20), &mut fut).await;
        assert!(timed.is_err(), "screen должен ещё спать по limit_req");
        drop(fut);
        root.finish();

        let spans = trace_spans(&capture);
        let check = access_check_under_root(&spans);
        assert_eq!(check.outcome, "aborted");
        let limit = span_by_name(&spans, "access.limit_req").expect("access.limit_req");
        assert_eq!(limit.outcome, "aborted");
        assert_eq!(limit.parent_span_id, Some(check.span_id));
        assert_eq!(trace_flag(limit, "delayed"), Some(true));
        assert!(trace_i64(limit, "wait_ms").unwrap() >= 900);
        assert_eq!(
            trace_text(check, "decision"),
            None,
            "решение не принято до отмены"
        );
    }

    #[tokio::test]
    async fn access_check_auth_request_status_is_traced_without_uri_or_headers() {
        let (addr, backend) = auth_backend(
            "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await;
        let (dir, config, access) = auth_request_fixture(addr);
        let headers = auth_request_headers();
        let peer: SocketAddr = "192.0.2.30:4321".parse().unwrap();
        let (stop, spans) = trace_screen(&access, &config.sites, peer, &headers).await;
        backend.await.unwrap();
        drop(dir);

        let (status, realm) = stop.expect("403 auth backend должен запретить");
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("auth_request"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(403));
        assert_eq!(check.outcome, "complete");
        assert_eq!(trace_flag(check, "error"), None);

        let auth = span_by_name(&spans, "access.auth_request").expect("access.auth_request");
        assert_eq!(auth.parent_span_id, Some(check.span_id));
        assert_eq!(auth.trace_id, check.trace_id);
        assert_eq!(trace_i64(auth, "http.response.status_code"), Some(403));
        assert_eq!(auth.outcome, "complete");
        assert_eq!(trace_flag(auth, "error"), None);
        let nested = spans
            .iter()
            .find(|span| span.name == "access.check" && span.parent_span_id == Some(auth.span_id))
            .expect("вложенный access.check для location auth_request");
        assert_eq!(trace_text(nested, "decision"), Some("allow"));
        assert_eq!(trace_text(nested, "reason"), Some("none"));
        for secret in [
            "auth-request-uri-canary",
            "auth-cookie-canary",
            "Y2FuYXJ5LWF1dGgtaGVhZGVy",
            "192.0.2.30",
            "/auth",
        ] {
            assert!(
                !span_text_contains(&spans, secret),
                "секрет в атрибутах: {secret}"
            );
        }
    }

    #[tokio::test]
    async fn access_check_auth_request_timeout_is_classified_as_timeout() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let slow = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
        let (dir, mut config, access) = auth_request_fixture(addr);
        for location in &mut config.sites[0].locations {
            if let Some(proxy) = location.proxy.as_mut() {
                proxy.read_timeout = Duration::from_millis(100);
            }
        }
        let headers = auth_request_headers();
        let peer: SocketAddr = "192.0.2.31:4321".parse().unwrap();
        let started = Instant::now();
        let (stop, spans) = trace_screen(&access, &config.sites, peer, &headers).await;
        let elapsed = started.elapsed();
        slow.abort();
        drop(dir);
        assert!(
            elapsed < Duration::from_secs(3),
            "таймаут должен сработать раньше 5s: {elapsed:?}"
        );

        let (status, realm) = stop.expect("таймаут auth backend должен запретить");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert!(realm.is_none());
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("auth_request"));
        assert_eq!(trace_i64(check, "http.response.status_code"), Some(500));
        assert_eq!(check.outcome, "error");
        assert_eq!(trace_flag(check, "error"), Some(true));
        assert_eq!(trace_text(check, "error.kind"), Some("timeout"));

        let auth = span_by_name(&spans, "access.auth_request").expect("access.auth_request");
        assert_eq!(trace_i64(auth, "http.response.status_code"), Some(504));
        assert_eq!(auth.outcome, "error");
        assert_eq!(trace_flag(auth, "error"), Some(true));
        assert_eq!(trace_text(auth, "error.kind"), Some("timeout"));
    }

    #[tokio::test]
    async fn access_check_auth_request_backend_reset_reports_connect() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let reset = tokio::spawn(async move {
            if let Ok((mut socket, _)) = listener.accept().await {
                let mut buf = [0u8; 4096];
                let _ = socket.read(&mut buf).await;
            }
        });
        let (dir, config, access) = auth_request_fixture(addr);
        let headers = auth_request_headers();
        let peer: SocketAddr = "192.0.2.32:4321".parse().unwrap();
        let (stop, spans) = trace_screen(&access, &config.sites, peer, &headers).await;
        reset.await.unwrap();
        drop(dir);

        let (status, _) = stop.expect("reserved auth backend должен запретить");
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let check = access_check_under_root(&spans);
        assert_eq!(trace_text(check, "decision"), Some("deny"));
        assert_eq!(trace_text(check, "reason"), Some("auth_request"));
        assert_eq!(trace_text(check, "error.kind"), Some("connect"));
        assert_eq!(check.outcome, "error");
        let auth = span_by_name(&spans, "access.auth_request").expect("access.auth_request");
        assert_eq!(trace_i64(auth, "http.response.status_code"), Some(502));
        assert_eq!(trace_text(auth, "error.kind"), Some("connect"));
        assert_eq!(auth.outcome, "error");
    }

    fn limited_io_pace() -> Arc<Pace> {
        Arc::new(Pace {
            epoch: AtomicU64::new(0),
            idle_ms: AtomicU64::new(75_000),
        })
    }

    #[tokio::test]
    async fn limited_io_vectored_writes_preserve_slices_and_partial_writes() {
        struct RecordingIo {
            output: Vec<u8>,
            vectored_calls: usize,
            plain_calls: usize,
            max_write: usize,
        }

        impl AsyncWrite for RecordingIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.plain_calls += 1;
                Poll::Ready(Err(io::Error::other("ожидалась vectored-запись")))
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls += 1;
                let mut left = self.max_write;
                let mut total = 0;
                for buf in bufs {
                    if left == 0 {
                        break;
                    }
                    let n = buf.len().min(left);
                    self.output.extend_from_slice(&buf[..n]);
                    left -= n;
                    total += n;
                }
                Poll::Ready(Ok(total))
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut io = LimitedIo::new(
            RecordingIo {
                output: Vec::new(),
                vectored_calls: 0,
                plain_calls: 0,
                max_write: 5,
            },
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
            8192,
            limited_io_pace(),
            false,
        );
        assert!(io.is_write_vectored());

        let buffers = [
            b"abc".to_vec(),
            Vec::new(),
            b"defghij".to_vec(),
            b"kl".to_vec(),
        ];
        let mut offsets = vec![0usize; buffers.len()];
        let total: usize = buffers.iter().map(Vec::len).sum();
        let mut written = 0;
        while written < total {
            let mut slices = Vec::new();
            for (buf, offset) in buffers.iter().zip(&offsets) {
                if *offset < buf.len() {
                    slices.push(IoSlice::new(&buf[*offset..]));
                }
            }
            let n = std::future::poll_fn(|cx| Pin::new(&mut io).poll_write_vectored(cx, &slices))
                .await
                .unwrap();
            assert!(n > 0 && n <= total - written, "n={n}");
            let mut left = n;
            for (buf, offset) in buffers.iter().zip(offsets.iter_mut()) {
                if left == 0 {
                    break;
                }
                let take = (buf.len() - *offset).min(left);
                *offset += take;
                left -= take;
            }
            assert_eq!(left, 0);
            written += n;
        }

        assert_eq!(io.inner.output.as_slice(), b"abcdefghijkl");
        assert_eq!(io.inner.plain_calls, 0);
        assert_eq!(
            io.inner.vectored_calls, 3,
            "max_write=5 должен дать частичные записи"
        );
    }

    #[tokio::test]
    async fn limited_io_vectored_falls_back_for_plain_writer() {
        struct PlainIo {
            output: Vec<u8>,
            plain_calls: usize,
            max_write: usize,
        }

        impl AsyncWrite for PlainIo {
            fn poll_write(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                self.plain_calls += 1;
                let n = buf.len().min(self.max_write);
                self.output.extend_from_slice(&buf[..n]);
                Poll::Ready(Ok(n))
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Ready(Ok(()))
            }
        }

        let mut io = LimitedIo::new(
            PlainIo {
                output: Vec::new(),
                plain_calls: 0,
                max_write: 4,
            },
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_secs(60),
            8192,
            limited_io_pace(),
            false,
        );
        assert!(!io.is_write_vectored());
        let first = std::future::poll_fn(|cx| {
            Pin::new(&mut io)
                .poll_write_vectored(cx, &[IoSlice::new(b"ab"), IoSlice::new(b"cdefgh")])
        })
        .await
        .unwrap();
        assert_eq!(
            first, 2,
            "не-векторный writer пишет только первый непустой буфер"
        );
        let mut rest: &[u8] = b"cdefgh";
        while !rest.is_empty() {
            let n = std::future::poll_fn(|cx| {
                Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(rest)])
            })
            .await
            .unwrap();
            assert!(n > 0);
            rest = &rest[n..];
        }
        assert_eq!(io.inner.output.as_slice(), b"abcdefgh");
        assert!(io.inner.plain_calls > 0);
    }

    #[tokio::test]
    async fn limited_io_vectored_write_times_out_when_blocked() {
        struct PendingIo {
            vectored_calls: usize,
        }

        impl AsyncWrite for PendingIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                self.vectored_calls += 1;
                Poll::Pending
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let mut io = LimitedIo::new(
            PendingIo { vectored_calls: 0 },
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_millis(20),
            8192,
            limited_io_pace(),
            false,
        );
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(b"abc")])
            }),
        )
        .await
        .expect("LimitedIo должен сам снять таймаут");
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert_eq!(
            io.inner.vectored_calls, 1,
            "после истечения таймаута inner не опрашивается"
        );
    }

    #[tokio::test]
    async fn limited_io_vectored_write_timeout_is_inactivity_based() {
        struct ScriptedIo {
            first: bool,
        }

        impl AsyncWrite for ScriptedIo {
            fn poll_write(
                self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _buf: &[u8],
            ) -> Poll<io::Result<usize>> {
                Poll::Pending
            }

            fn poll_write_vectored(
                mut self: Pin<&mut Self>,
                _cx: &mut Context<'_>,
                _bufs: &[IoSlice<'_>],
            ) -> Poll<io::Result<usize>> {
                if self.first {
                    self.first = false;
                    Poll::Ready(Ok(1))
                } else {
                    Poll::Pending
                }
            }

            fn is_write_vectored(&self) -> bool {
                true
            }

            fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }

            fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
                Poll::Pending
            }
        }

        let mut io = LimitedIo::new(
            ScriptedIo { first: true },
            Duration::from_secs(60),
            Duration::from_secs(60),
            Duration::from_millis(100),
            8192,
            limited_io_pace(),
            false,
        );
        let first = std::future::poll_fn(|cx| {
            Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(b"abc")])
        })
        .await
        .unwrap();
        assert_eq!(first, 1);
        tokio::time::sleep(Duration::from_millis(150)).await;
        let started = Instant::now();
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            std::future::poll_fn(|cx| {
                Pin::new(&mut io).poll_write_vectored(cx, &[IoSlice::new(b"abc")])
            }),
        )
        .await
        .expect("вторая операция должна сама снять таймаут");
        assert_eq!(result.unwrap_err().kind(), ErrorKind::TimedOut);
        assert!(
            started.elapsed() >= Duration::from_millis(80),
            "простой между успешными операциями не должен расходовать write timeout"
        );
        assert!(started.elapsed() < Duration::from_secs(1));
    }

    #[tokio::test]
    async fn limited_io_header_timeout_is_absolute_and_body_timeout_is_per_read() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let (mut client, server) = tokio::io::duplex(256);
        let mut io = LimitedIo::new(
            server,
            Duration::from_millis(200),
            Duration::from_millis(200),
            Duration::from_secs(60),
            8192,
            limited_io_pace(),
            true,
        );
        let writer = tokio::spawn(async move {
            for (i, byte) in b"GET / ".iter().enumerate() {
                if i > 0 {
                    tokio::time::sleep(Duration::from_millis(60)).await;
                }
                if client.write_all(&[*byte]).await.is_err() {
                    break;
                }
            }
        });
        let result = tokio::time::timeout(Duration::from_secs(2), async {
            let mut buf = [0u8; 64];
            loop {
                match io.read(&mut buf).await {
                    Ok(0) => panic!("неожиданный EOF"),
                    Ok(_) => {}
                    Err(err) => break err,
                }
            }
        })
        .await
        .expect("заголовок должен сам снять таймаут");
        assert_eq!(result.kind(), ErrorKind::TimedOut);
        writer.abort();
        let _ = writer.await;

        let request_head = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n";
        let (mut client, server) = tokio::io::duplex(256);
        let mut io = LimitedIo::new(
            server,
            Duration::from_millis(300),
            Duration::from_millis(300),
            Duration::from_secs(60),
            8192,
            limited_io_pace(),
            true,
        );
        let writer = tokio::spawn(async move {
            let _ = client.write_all(request_head).await;
            for byte in b"body" {
                tokio::time::sleep(Duration::from_millis(120)).await;
                if client.write_all(&[*byte]).await.is_err() {
                    break;
                }
            }
        });
        let expected = request_head.len() + 4;
        let mut received = Vec::new();
        tokio::time::timeout(Duration::from_secs(3), async {
            let mut buf = [0u8; 128];
            while received.len() < expected {
                let n = io.read(&mut buf).await.expect("тело не должно таймаутить");
                assert!(n > 0, "неожиданный EOF");
                received.extend_from_slice(&buf[..n]);
            }
        })
        .await
        .expect("тело должно прочитаться");
        writer.await.unwrap();
        assert_eq!(&received[request_head.len()..], b"body");
    }

    /// Полный путь конфиг → сервер → HTTP/1.1: `types`/`default_type`,
    /// подключённые через `include mime.types;`, управляют Content-Type
    /// обычной отдачи, HEAD, Range и gzip_static.
    #[tokio::test]
    async fn loaded_types_and_default_type_set_static_content_type() {
        use std::io::Write as _;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("public");
        std::fs::create_dir_all(root.join("override")).unwrap();
        for name in [
            "index.html",
            "site.css",
            "app.js",
            "data.json",
            "font.woff2",
            "x.custom",
            "notes",
            "mystery.unknown",
            "UPPER.HTML",
            "archive.tar.gz",
            "override/index.html",
            "override/plain",
            "override/x.custom",
        ] {
            std::fs::write(root.join(name), format!("BODY {name}")).unwrap();
        }
        // gzip_static: Content-Type должен браться по исходному пути, а не по `.gz`.
        let plain = stream_pattern(256 * 1024 + 3);
        std::fs::write(root.join("gzfile.css"), &plain).unwrap();
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(&plain).unwrap();
        let gz = encoder.finish().unwrap();
        std::fs::write(root.join("gzfile.css.gz"), &gz).unwrap();

        std::fs::write(
            dir.path().join("mime.types"),
            r#"
            # типичный nginx mime.types, подключаемый относительно конфига
            types {
                text/html html htm;
                text/css css;
                text/javascript js;
                application/json json;
                font/woff2 woff2;
                application/x-custom custom;
            }
            "#,
        )
        .unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    include mime.types;
                    default_type text/x-default;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        gzip_static on;
                        location / {{ }}
                        location /override/ {{
                            default_type text/x-override;
                            types {{
                                text/x-local-html html;
                                application/x-local-ext custom;
                            }}
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        async fn get(addr: SocketAddr, request: &str) -> String {
            let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
            client.write_all(request.as_bytes()).await.unwrap();
            let raw = tokio::time::timeout(Duration::from_secs(2), read_response(&mut client))
                .await
                .unwrap()
                .unwrap();
            String::from_utf8_lossy(&raw).into_owned()
        }
        fn status(response: &str) -> &str {
            response.lines().next().unwrap_or("")
        }
        fn header<'a>(response: &'a str, name: &str) -> Option<&'a str> {
            let end = response.find("\r\n\r\n").unwrap_or(response.len());
            response[..end].split("\r\n").skip(1).find_map(|line| {
                let (key, value) = line.split_once(':')?;
                if key.eq_ignore_ascii_case(name) {
                    Some(value.trim())
                } else {
                    None
                }
            })
        }

        for (name, expected) in [
            ("index.html", "text/html"),
            ("site.css", "text/css"),
            ("app.js", "text/javascript"),
            ("data.json", "application/json"),
            ("font.woff2", "font/woff2"),
            ("x.custom", "application/x-custom"),
            ("notes", "text/x-default"),
            ("mystery.unknown", "text/x-default"),
            ("UPPER.HTML", "text/html"),
            ("archive.tar.gz", "text/x-default"),
            ("override/index.html", "text/x-local-html"),
            ("override/plain", "text/x-override"),
            ("override/x.custom", "application/x-local-ext"),
        ] {
            let response = get(
                addr,
                &format!("GET /{name} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"),
            )
            .await;
            assert!(
                status(&response).contains("200"),
                "{name} -> {}",
                status(&response)
            );
            assert_eq!(header(&response, "content-type"), Some(expected), "{name}");
            assert_eq!(
                response.split("\r\n\r\n").nth(1).unwrap_or(""),
                format!("BODY {name}"),
                "{name}: тело не должно меняться"
            );
        }

        // HEAD: заголовок типа тот же, тела нет.
        let head = get(
            addr,
            "HEAD /site.css HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status(&head).contains("200"), "{head}");
        assert_eq!(header(&head, "content-type"), Some("text/css"));
        assert_eq!(header(&head, "content-length"), Some("13"));
        assert_eq!(head.split("\r\n\r\n").nth(1).unwrap_or(""), "");

        // Range: у 206 Content-Type тот же, что у полного файла.
        let ranged = get(
            addr,
            "GET /site.css HTTP/1.1\r\nHost: t\r\nRange: bytes=0-3\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(status(&ranged).contains("206"), "{ranged}");
        assert_eq!(header(&ranged, "content-type"), Some("text/css"));
        assert_eq!(header(&ranged, "content-range"), Some("bytes 0-3/13"));
        assert_eq!(ranged.split("\r\n\r\n").nth(1).unwrap_or(""), "BODY");

        // gzip_static: тип исходного файла `.css`, а не `.gz`.
        let gz_response = get(
            addr,
            "GET /gzfile.css HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            status(&gz_response).contains("200"),
            "{}",
            status(&gz_response)
        );
        assert_eq!(header(&gz_response, "content-type"), Some("text/css"));
        assert_eq!(header(&gz_response, "content-encoding"), Some("gzip"));
        let expected_gz = gz.len().to_string();
        assert_eq!(
            header(&gz_response, "content-length"),
            Some(expected_gz.as_str())
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    // --- P0-02/P0-03: снимок переменных и файловые access-логи ---

    fn unit_access_sink(dir: &tempfile::TempDir, name: &str, format: &str) -> Arc<AccessLogSink> {
        use crate::config::{AccessLogDestination, LogFile, LogFormat};
        let path = dir.path().join(name);
        let template =
            vars::parse_template(format, false, &std::collections::HashSet::new()).unwrap();
        Arc::new(AccessLogSink {
            format: Arc::new(LogFormat {
                name: "unit".to_string(),
                template,
                escape: vars::LogEscape::Default,
            }),
            destination: AccessLogDestination::File {
                path: path.clone(),
                file: LogFile::open(&path).unwrap(),
            },
            condition: None,
        })
    }

    fn unit_log_snapshot(sent_headers: HeaderMap) -> vars::LogSnapshot {
        vars::LogSnapshot {
            parts: vars::Parts {
                uri: "/stream".into(),
                args: "x=1".into(),
                request_uri: "/stream?x=1".into(),
                host: "t".into(),
                remote_addr: "127.0.0.1".into(),
                scheme: "http".into(),
                method: "GET".into(),
                server_name: "t".into(),
                content_length: String::new(),
                protocol: "HTTP/1.1".into(),
                remote_port: "8080".into(),
                server_addr: "127.0.0.1".into(),
                server_port: "80".into(),
                https: false,
                request_id: "0000000000000007".into(),
                request_length: 42,
            },
            headers: HeaderMap::new(),
            sent_headers,
            http_vars: Arc::new(HttpVars::default()),
            proxy: None,
            secure: None,
            fastcgi: None,
            extra: crate::extra::Extra::default(),
            upstream_cache_status: String::new(),
            auth_vars: HashMap::new(),
        }
    }

    #[tokio::test]
    async fn file_access_log_uses_final_body_values_for_complete_and_aborted_h3() {
        let dir = tempfile::tempdir().unwrap();
        let format =
            "$status|$body_bytes_sent|$bytes_sent|$request_time|$sent_http_x_unit|$request";
        let sink = unit_access_sink(&dir, "complete.log", format);
        let mut sent = HeaderMap::new();
        sent.insert("x-unit", "yes".parse().unwrap());
        let body: RespBody =
            TestBody::new([TestFrame::Data(b"ab"), TestFrame::Data(b"cde")]).boxed();
        let response = Response::builder()
            .status(StatusCode::OK)
            .header("x-unit", "yes")
            .body(body)
            .unwrap();
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.access_logs = vec![Arc::clone(&sink)];
        fields.log = Some(unit_log_snapshot(sent.clone()));
        let mut response = access_logged(response, fields);
        while next_frame(&mut response).is_some() {}
        let text = std::fs::read_to_string(sink.path().unwrap()).unwrap();
        let fields: Vec<&str> = text.trim_end().split('|').collect();
        assert_eq!(fields.len(), 6, "{text}");
        assert_eq!(fields[0], "200");
        assert_eq!(fields[1], "5");
        // 5 байт тела + статус-строка "HTTP/1.1 200 OK\r\n" (17) + пустая
        // строка (2) + заголовок "x-unit: yes\r\n" (13) = 5 + 32.
        assert_eq!(fields[2], "37", "{text}");
        assert_eq!(fields[3].split_once('.').unwrap().1.len(), 3);
        assert_eq!(fields[4], "yes");
        assert_eq!(fields[5], "GET /stream?x=1 HTTP/1.1");
        drop(response);
        assert_eq!(
            std::fs::read_to_string(sink.path().unwrap())
                .unwrap()
                .lines()
                .count(),
            1
        );

        let sink = unit_access_sink(&dir, "abort.log", "$status|$body_bytes_sent|$bytes_sent");
        let body: RespBody = TestBody::new([TestFrame::Data(b"abc"), TestFrame::Pending]).boxed();
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap();
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.access_logs = vec![Arc::clone(&sink)];
        fields.log = Some(unit_log_snapshot(HeaderMap::new()));
        let mut response = access_body(response, fields, AccessMode::H3);
        let frame = response.body_mut().frame().await.unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"abc"));
        assert!(
            std::fs::read_to_string(sink.path().unwrap())
                .unwrap()
                .is_empty(),
            "до завершения H3-тела строка не пишется"
        );
        drop(response);
        let text = std::fs::read_to_string(sink.path().unwrap()).unwrap();
        // 3 байта тела + 19 байт оценки заголовков (статус-строка 17 + CRLF 2).
        assert_eq!(text.trim_end(), "200|3|22", "{text}");

        // H1/H2 (AccessMode::Hyper): Drop до конца тела — aborted, но строка
        // пишется с уже отданными байтами и итоговым статусом.
        let sink = unit_access_sink(
            &dir,
            "hyper-abort.log",
            "$status|$body_bytes_sent|$bytes_sent",
        );
        let body: RespBody = TestBody::new([TestFrame::Data(b"ab"), TestFrame::Pending]).boxed();
        let response = Response::builder()
            .status(StatusCode::OK)
            .body(body)
            .unwrap();
        let mut fields = test_access_fields(Method::GET, StatusCode::OK);
        fields.access_logs = vec![Arc::clone(&sink)];
        fields.log = Some(unit_log_snapshot(HeaderMap::new()));
        let mut response = access_logged(response, fields);
        let frame = next_frame(&mut response).unwrap().unwrap();
        assert_eq!(frame.into_data().unwrap(), Bytes::from_static(b"ab"));
        drop(response);
        let text = std::fs::read_to_string(sink.path().unwrap()).unwrap();
        assert_eq!(text.trim_end(), "200|2|21", "{text}");
    }

    async fn wait_log_lines(path: &std::path::Path, want: usize) -> String {
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = std::fs::read_to_string(path).unwrap_or_default();
            if text.lines().count() >= want {
                return text;
            }
            assert!(
                Instant::now() < deadline,
                "нет {want} строк в {}: {text:?}",
                path.display()
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    async fn h1_exchange(addr: SocketAddr, request: &str) -> (String, u16) {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        let local_port = client.local_addr().unwrap().port();
        client.write_all(request.as_bytes()).await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(2), read_response(&mut client))
            .await
            .unwrap()
            .unwrap();
        (String::from_utf8_lossy(&raw).into_owned(), local_port)
    }

    /// `<PRI>Mmm dd hh:mm:ss ` — ровно 15 символов локального времени nginx
    /// (`%s %2d %02d:%02d:%02d`), день дополнен пробелом.
    fn assert_syslog_timestamp(timestamp: &str) {
        let bytes = timestamp.as_bytes();
        assert_eq!(bytes.len(), 15, "{timestamp:?}");
        assert!(
            bytes[..3].iter().all(|byte| byte.is_ascii_alphabetic()),
            "{timestamp:?}"
        );
        assert_eq!(bytes[3], b' ', "{timestamp:?}");
        assert!(
            bytes[4] == b' ' || bytes[4].is_ascii_digit(),
            "day must be space padded: {timestamp:?}"
        );
        assert!(bytes[5].is_ascii_digit(), "{timestamp:?}");
        assert_eq!(bytes[6], b' ', "{timestamp:?}");
        for index in [7, 8, 10, 11, 13, 14] {
            assert!(bytes[index].is_ascii_digit(), "{timestamp:?}");
        }
        assert_eq!(bytes[9], b':', "{timestamp:?}");
        assert_eq!(bytes[12], b':', "{timestamp:?}");
    }

    /// Разобрать датаграмму на PRI, timestamp и остаток заголовка+сообщения.
    fn parse_syslog_datagram(datagram: &[u8]) -> (u16, String, String) {
        let text = std::str::from_utf8(datagram).expect("syslog datagram is UTF-8");
        assert!(
            !text.ends_with('\n'),
            "syslog access_log не добавляет перевод строки файла: {text:?}"
        );
        let rest = text.strip_prefix('<').expect("syslog PRI");
        let (priority, rest) = rest.split_once('>').expect("syslog PRI close");
        let priority: u16 = priority.parse().expect("numeric syslog PRI");
        assert!(rest.len() > 16, "short syslog header: {text:?}");
        let (timestamp, rest) = rest.split_at(15);
        assert_syslog_timestamp(timestamp);
        let rest = rest
            .strip_prefix(' ')
            .expect("space after syslog timestamp");
        (priority, timestamp.to_string(), rest.to_string())
    }

    async fn recv_syslog_datagram(socket: &tokio::net::UdpSocket) -> Vec<u8> {
        let mut buffer = vec![0u8; 8192];
        let (size, _) = tokio::time::timeout(Duration::from_secs(3), socket.recv_from(&mut buffer))
            .await
            .expect("syslog datagram was not delivered")
            .unwrap();
        buffer.truncate(size);
        buffer
    }

    #[tokio::test]
    async fn nginx_access_log_file_gets_final_snapshot_and_off_silences() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"hello body").unwrap();
        std::fs::write(root.join("own"), b"own-body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log_text = dir
            .path()
            .join("access.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let own_text = dir
            .path()
            .join("own.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format snap '$remote_addr|$remote_port|$server_addr|$server_port|$status|$request_time|$request_length|$body_bytes_sent|$bytes_sent|$request|$is_args|$content_type|$https|$request_id|$cookie_sid|$sent_http_content_type|$sent_http_x_custom|$sent_http_connection';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        add_header X-Custom yes;
                        access_log "{log_text}" snap;
                        location / {{ }}
                        location /quiet {{ access_log off; }}
                        location /own {{ access_log "{own_text}" combined; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html?x=1 HTTP/1.1\r\nHost: t\r\nCookie: sid=abc123\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n";
        let (response, client_port) = h1_exchange(addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(
            response.to_ascii_lowercase().contains("x-custom: yes"),
            "{response}"
        );
        let text = wait_log_lines(&dir.path().join("access.log"), 1).await;
        let fields: Vec<&str> = text.lines().next().unwrap().split('|').collect();
        assert_eq!(fields.len(), 18, "{text}");
        assert_eq!(fields[0], "127.0.0.1");
        assert_eq!(fields[1].parse::<u16>().unwrap(), client_port);
        assert_eq!(fields[2], "127.0.0.1");
        assert_eq!(fields[3].parse::<u16>().unwrap(), addr.port());
        assert_eq!(fields[4], "200");
        let (whole, frac) = fields[5].split_once('.').unwrap();
        assert!(
            !whole.is_empty() && whole.bytes().all(|b| b.is_ascii_digit()),
            "{}",
            fields[5]
        );
        assert_eq!(frac.len(), 3, "{}", fields[5]);
        // Для HTTP/1.1 оценка совпадает с реально отправленными байтами
        // (строка запроса + заголовки, тела нет).
        assert_eq!(fields[6], request.len().to_string());
        assert_eq!(fields[7], "10");
        assert!(fields[8].parse::<u64>().unwrap() > 10, "{}", fields[8]);
        assert_eq!(fields[9], "GET /index.html?x=1 HTTP/1.1");
        assert_eq!(fields[10], "?");
        assert_eq!(fields[11], "text/plain");
        assert_eq!(fields[12], "-");
        assert_eq!(fields[13].len(), 16);
        assert_eq!(u64::from_str_radix(fields[13], 16).unwrap(), 1);
        assert_eq!(fields[14], "abc123");
        assert!(fields[15].contains("text/html"), "{}", fields[15]);
        assert_eq!(fields[16], "yes");
        assert_eq!(fields[17], "close");
        let before_quiet = std::fs::read_to_string(dir.path().join("access.log")).unwrap();

        let quiet_request = "GET /quiet HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (quiet_response, _) = h1_exchange(addr, quiet_request).await;
        assert!(
            quiet_response.starts_with("HTTP/1.1 404"),
            "{quiet_response}"
        );
        tokio::time::sleep(Duration::from_millis(80)).await;
        assert_eq!(
            std::fs::read_to_string(dir.path().join("access.log")).unwrap(),
            before_quiet,
            "access_log off не должен писать файл"
        );

        let own_request = "GET /own HTTP/1.1\r\nHost: t\r\nCookie: sid=CANARY_COOKIE_VALUE\r\nAuthorization: Basic YWxpY2U6c2VjcmV0LWNhbmFyeQ==\r\nUser-Agent: test-agent\r\nConnection: close\r\n\r\n";
        let (own_response, _) = h1_exchange(addr, own_request).await;
        assert!(
            own_response.starts_with("HTTP/1.1 200 OK"),
            "{own_response}"
        );
        let own_text = wait_log_lines(&dir.path().join("own.log"), 1).await;
        let own_line = own_text.lines().next().unwrap();
        assert!(own_line.starts_with("127.0.0.1 - alice "), "{own_line}");
        assert!(
            own_line.contains("\"GET /own HTTP/1.1\" 200 8 \"-\" \"test-agent\""),
            "{own_line}"
        );
        // Authorization/Cookie не попадают в combined ни значением, ни токеном.
        assert!(!own_line.contains("CANARY_COOKIE_VALUE"), "{own_line}");
        assert!(!own_line.contains("secret-canary"), "{own_line}");
        assert!(
            !own_line.contains("YWxpY2U6c2VjcmV0LWNhbmFyeQ"),
            "{own_line}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("access.log")).unwrap(),
            before_quiet,
            "свой формат location не должен дублироваться в server-лог"
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_syslog_udp_default_combined_and_repeated_messages() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"syslog-body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syslog_port = listener.local_addr().unwrap().port();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=127.0.0.1:{syslog_port};
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sink = config.sites[0].reply.access_logs[0]
            .syslog()
            .expect("default syslog sink")
            .clone();
        assert_eq!((sink.facility(), sink.severity()), (23, 6));
        assert_eq!(sink.tag(), "nginx");
        let hostname = sink
            .hostname()
            .expect("default syslog header includes hostname")
            .to_string();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html HTTP/1.1\r\nHost: t\r\nUser-Agent: agent-x\r\nConnection: close\r\n\r\n";
        for _ in 0..2 {
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
        for _ in 0..2 {
            let datagram = recv_syslog_datagram(&listener).await;
            let (priority, _timestamp, rest) = parse_syslog_datagram(&datagram);
            assert_eq!(priority, 190, "PRI по умолчанию: local7 * 8 + info");
            let message = rest
                .strip_prefix(&format!("{hostname} nginx: "))
                .unwrap_or_else(|| panic!("unexpected syslog header: {rest:?}"));
            assert!(message.starts_with("127.0.0.1 - - ["), "{message}");
            assert!(
                message.contains("\"GET /index.html HTTP/1.1\" 200 11 \"-\" \"agent-x\""),
                "{message}"
            );
            assert!(!message.contains('\n'), "{message:?}");
        }

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_syslog_udp_params_condition_nohostname_and_file_sink_coexist() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"ok-bytes").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let file_log = dir.path().join("file.log");
        let file_text = file_log.display().to_string().replace('\\', "/");
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syslog_port = listener.local_addr().unwrap().port();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format probe '$status|$uri';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=127.0.0.1:{syslog_port},facility=authpriv,severity=debug,tag=Custom_Tag,nohostname probe if=$arg_log;
                        access_log syslog:server=127.0.0.1:{syslog_port},facility=local2,severity=notice,tag=second probe;
                        access_log "{file_text}" probe;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sinks = &config.sites[0].reply.access_logs;
        assert_eq!(sinks.len(), 3);
        let conditional = sinks[0].syslog().unwrap().clone();
        let unconditional = sinks[1].syslog().unwrap().clone();
        assert_eq!(conditional.priority(), 87, "authpriv(10)*8 + debug(7)");
        assert!(conditional.hostname().is_none(), "nohostname убирает хост");
        assert_eq!(unconditional.priority(), 149, "local2(18)*8 + notice(5)");
        let second_host = unconditional.hostname().unwrap().to_string();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // if=$arg_log=1: пишут оба syslog-приёмника и файл.
        let (response, _) = h1_exchange(
            addr,
            "GET /index.html?log=1 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let (priority, timestamp, rest) =
            parse_syslog_datagram(&recv_syslog_datagram(&listener).await);
        assert_eq!(priority, 87);
        assert_syslog_timestamp(&timestamp);
        assert_eq!(rest, "Custom_Tag: 200|/index.html");
        let (priority, timestamp, rest) =
            parse_syslog_datagram(&recv_syslog_datagram(&listener).await);
        assert_eq!(priority, 149);
        assert_syslog_timestamp(&timestamp);
        assert_eq!(rest, format!("{second_host} second: 200|/index.html"));
        assert_eq!(wait_log_lines(&file_log, 1).await, "200|/index.html\n");

        // if=$arg_log=0: условный приёмник молчит, остальные пишут.
        let (response, _) = h1_exchange(
            addr,
            "GET /index.html?log=0 HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let (priority, _, rest) = parse_syslog_datagram(&recv_syslog_datagram(&listener).await);
        assert_eq!(priority, 149);
        assert_eq!(rest, format!("{second_host} second: 200|/index.html"));
        let mut extra = [0u8; 256];
        assert!(
            tokio::time::timeout(Duration::from_millis(250), listener.recv_from(&mut extra))
                .await
                .is_err(),
            "if=$arg_log=0 должен подавлять только свой приёмник"
        );
        assert_eq!(
            wait_log_lines(&file_log, 2).await,
            "200|/index.html\n200|/index.html\n"
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_syslog_delivery_error_never_fails_request() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"still-served").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let file_log = dir.path().join("file.log");
        let file_text = file_log.display().to_string().replace('\\', "/");
        // Порт, который больше никто не слушает: UDP-датаграмма уходит в
        // никуда, а на Windows/Linux возможна ошибка send/ICMP unreachable.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format probe '$status|$uri';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=127.0.0.1:{closed_port},tag=dead probe;
                        access_log "{file_text}" probe;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert!(config.sites[0].reply.access_logs[0].syslog().is_some());
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        for _ in 0..3 {
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            assert!(response.contains("still-served"), "{response}");
        }
        // Ошибка доставки в syslog не мешает остальным приёмникам.
        let lines = wait_log_lines(&file_log, 3).await;
        assert_eq!(lines, "200|/index.html\n200|/index.html\n200|/index.html\n");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn nginx_access_log_syslog_unix_datagram_socket() {
        use std::os::unix::net::UnixDatagram;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"unix-dgram").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let socket_path = dir.path().join("syslog.sock");
        let listener = UnixDatagram::bind(&socket_path).unwrap();
        listener
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let socket_text = socket_path.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format probe '$status|$uri';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log syslog:server=unix:{socket_text},tag=unix probe;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sink = config.sites[0].reply.access_logs[0]
            .syslog()
            .unwrap()
            .clone();
        let hostname = sink.hostname().unwrap().to_string();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let (response, _) = h1_exchange(
            addr,
            "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let received = tokio::task::spawn_blocking(move || {
            let mut buffer = vec![0u8; 8192];
            let size = listener.recv(&mut buffer).expect("unix syslog datagram");
            buffer.truncate(size);
            buffer
        })
        .await
        .unwrap();
        let (priority, timestamp, rest) = parse_syslog_datagram(&received);
        assert_eq!(priority, 190);
        assert_syslog_timestamp(&timestamp);
        assert_eq!(rest, format!("{hostname} unix: 200|/index.html"));

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_error_log_syslog_udp_captures_rewrite_debug_and_cycle_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let root_text = slash_text(&root);
        let listener = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let syslog_port = listener.local_addr().unwrap().port();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    error_log syslog:server=127.0.0.1:{syslog_port},facility=local5,tag=http_probe,nohostname,severity=debug debug;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        rewrite_log on;
                        location = /old {{ rewrite ^/old$ /echo?x=1 last; }}
                        location = /echo {{ return 200 "ok-body"; }}
                        location = /loop {{ rewrite ^ /loop last; }}
                        location / {{ return 200 root; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
        let _guard = tracing::subscriber::set_default(subscriber);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // Реальный запрос порождает tracing::debug!(target: "rewrite"). Его
        // должна получить syslog-цель http-контекста (унаследованная server/
        // location через task-local error_log).
        let (response, _) = h1_exchange(
            addr,
            "GET /old?token=topsecret HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        assert!(response.contains("ok-body"), "{response}");

        let mut seen = Vec::new();
        let mut rewrite_seen = false;
        let mut buffer = vec![0u8; 8192];
        for _ in 0..12 {
            let Ok(Ok((size, _))) =
                tokio::time::timeout(Duration::from_millis(500), listener.recv_from(&mut buffer))
                    .await
            else {
                break;
            };
            let (priority, timestamp, rest) = parse_syslog_datagram(&buffer[..size]);
            assert_syslog_timestamp(&timestamp);
            seen.push(format!("<{priority}> {rest}"));
            if priority != 175 {
                continue;
            }
            let Some(message) = rest.strip_prefix("http_probe: ") else {
                continue;
            };
            if !message.contains(" [debug] ") || !message.contains("rewrite") {
                continue;
            }
            assert!(message.contains("/old"), "{message:?}");
            assert!(!message.contains("topsecret"), "{message:?}");
            // Сообщение — уже готовая строка error_log: syslog-заголовок
            // добавляется один раз, новых `<PRI>`/`http_probe:` внутри нет.
            assert!(!message.contains('<'), "{message:?}");
            assert!(!message.contains("http_probe: "), "{message:?}");
            rewrite_seen = true;
            break;
        }
        assert!(rewrite_seen, "rewrite debug не пришёл в syslog: {seen:?}");

        // Настоящая ошибка (цикл rewrite) получает severity error (PRI 171)
        // независимо от severity=debug в параметрах syslog-пира.
        let (response, _) = h1_exchange(
            addr,
            "GET /loop HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            response.starts_with("HTTP/1.1 500 Internal Server Error"),
            "{response}"
        );
        let mut seen = Vec::new();
        let mut error_seen = false;
        for _ in 0..20 {
            let Ok(Ok((size, _))) =
                tokio::time::timeout(Duration::from_millis(500), listener.recv_from(&mut buffer))
                    .await
            else {
                break;
            };
            let (priority, timestamp, rest) = parse_syslog_datagram(&buffer[..size]);
            assert_syslog_timestamp(&timestamp);
            seen.push(format!("<{priority}> {rest}"));
            if priority != 171 {
                continue;
            }
            let Some(message) = rest.strip_prefix("http_probe: ") else {
                continue;
            };
            if message.contains(" [error] ")
                && message.contains("rewrite or internal redirection cycle")
            {
                assert!(!message.contains('<'), "{message:?}");
                assert!(!message.contains("http_probe: "), "{message:?}");
                error_seen = true;
                break;
            }
        }
        assert!(
            error_seen,
            "rewrite cycle error не пришёл в syslog: {seen:?}"
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_error_log_syslog_delivery_error_never_fails_request_and_file_sink_coexists() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        let root_text = slash_text(&root);
        let file_log = dir.path().join("error.log");
        let file_text = slash_text(&file_log);
        // Порт, который больше никто не слушает: connect/send могут вернуть
        // ошибку, но запрос не должен из-за этого упасть.
        let closed = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                error_log syslog:server=127.0.0.1:{closed_port},tag=dead debug;
                error_log "{file_text}" debug;
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        rewrite_log on;
                        location = /ok {{ rewrite ^/never$ /none break; return 200 "still-ok"; }}
                        location / {{ return 200 "still-ok"; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let entries = config.error_log.as_ref().unwrap().entries();
        assert_eq!(entries.len(), 2);
        assert!(matches!(
            entries[0].target,
            crate::config::ErrorLogTarget::Syslog(_)
        ));
        assert!(matches!(
            entries[1].target,
            crate::config::ErrorLogTarget::File(_)
        ));
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
        let _guard = tracing::subscriber::set_default(subscriber);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        for _ in 0..3 {
            let (response, _) = h1_exchange(
                addr,
                "GET /ok HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            assert!(response.contains("still-ok"), "{response}");
        }
        let _ = wait_log_lines(&file_log, 1).await;
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            let text = std::fs::read_to_string(&file_log).unwrap_or_default();
            if text.contains("[debug]") && text.contains("rewrite") {
                assert!(text.contains("/ok"), "{text:?}");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "rewrite debug не записан в файл: {text:?}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_works_for_cleartext_http2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"h2 body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log_text = dir
            .path()
            .join("h2.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format h2 '$request|$status|$body_bytes_sent|$bytes_sent|$cookie_theme|$sent_http_content_type';
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        access_log "{log_text}" h2;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let request = Request::builder()
            .method(Method::GET)
            .uri("/index.html")
            .header("cookie", "theme=dark")
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(received, b"h2 body");
        drop(client);
        let text = wait_log_lines(&dir.path().join("h2.log"), 1).await;
        let fields: Vec<&str> = text.lines().next().unwrap().split('|').collect();
        assert_eq!(fields.len(), 6, "{text}");
        assert_eq!(fields[0], "GET /index.html HTTP/2.0");
        assert_eq!(fields[1], "200");
        assert_eq!(fields[2], "7");
        assert!(fields[3].parse::<u64>().unwrap() > 7, "{}", fields[3]);
        assert_eq!(fields[4], "dark");
        assert!(fields[5].contains("text/html"), "{}", fields[5]);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn nginx_access_log_buffer_full_flush_timer_and_shutdown() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"buffered body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let buffered_path = dir.path().join("buffered.log");
        let timer_path = dir.path().join("timer.log");
        let buffered_text = buffered_path.display().to_string().replace('\\', "/");
        let timer_text = timer_path.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format line '$status|$uri|$body_bytes_sent';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log "{buffered_text}" line buffer=64;
                        access_log "{timer_text}" line buffer=4k flush=120ms;
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let request = "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (response, _) = h1_exchange(addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        // flush=120ms: строка должна попасть на диск по таймеру без остановки.
        let timer = wait_log_lines(&timer_path, 1).await;
        assert_eq!(timer.lines().count(), 1, "{timer:?}");
        assert_eq!(timer.trim_end(), "200|/index.html|13");
        // Без flush и без переполнения строка остаётся в памяти.
        assert!(
            std::fs::read(&buffered_path).unwrap().is_empty(),
            "buffer-only access_log не должен писать до переполнения"
        );

        // 5 строк по 19 байт при buffer=64: на 4-й происходит сброс первых
        // трёх строк, затем в буфере остаются 2 строки до остановки.
        for _ in 0..4 {
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
        let before = std::fs::read_to_string(&buffered_path).unwrap();
        assert_eq!(before.lines().count(), 3, "{before:?}");
        assert!(before.lines().all(|line| line == "200|/index.html|13"));

        shutdown.cancel();
        serve.await.unwrap();
        let after = std::fs::read_to_string(&buffered_path).unwrap();
        assert_eq!(after.lines().count(), 5, "{after:?}");
        assert!(after.lines().all(|line| line == "200|/index.html|13"));
        let timer_after = std::fs::read_to_string(&timer_path).unwrap();
        assert_eq!(timer_after.lines().count(), 5, "{timer_after:?}");
    }

    fn read_multi_gzip_log(path: &std::path::Path) -> String {
        use std::io::Read as _;
        let bytes = std::fs::read(path).unwrap();
        assert!(!bytes.is_empty(), "{} пуст", path.display());
        assert_eq!(&bytes[..2], &[0x1f, 0x8b], "{} не gzip", path.display());
        let mut decoder = flate2::read::MultiGzDecoder::new(bytes.as_slice());
        let mut text = String::new();
        decoder.read_to_string(&mut text).unwrap();
        text
    }

    #[tokio::test]
    async fn nginx_access_log_gzip_levels_if_conditions_and_duplicate_sink() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for sub in ["cond", "gzip", "dup"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
            std::fs::write(root.join(sub).join("index.html"), b"ok").unwrap();
        }
        let root_text = root.display().to_string().replace('\\', "/");
        let path = |name: &str| {
            dir.path()
                .join(name)
                .display()
                .to_string()
                .replace('\\', "/")
        };
        let cond = path("cond.log");
        let a = path("a.log");
        let b = path("b.log");
        let status_log = path("status.log");
        let all = path("all.log");
        let g1 = path("g1.log");
        let g9 = path("g9.log");
        let gd = path("gd.log");
        let dup = path("dup.log");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format cl '$status|$uri|$arg_log|$arg_a|$arg_b';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /cond/ {{
                            access_log "{cond}" cl if=$arg_log;
                            access_log "{a}" cl if=$arg_a;
                            access_log "{b}" cl if=$arg_b;
                            access_log "{status_log}" cl if=$status;
                            access_log "{all}" cl;
                        }}
                        location /gzip/ {{
                            access_log "{g1}" cl buffer=128 gzip=1;
                            access_log "{g9}" cl buffer=128 gzip=9;
                            access_log "{gd}" cl gzip;
                        }}
                        location /dup/ {{
                            access_log "{dup}" cl;
                            access_log "{dup}" cl;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // if=...: пусто и ровно "0" не пишут, "1", "00" и "yes" пишут.
        for query in [
            "log=1",
            "log=0",
            "log=",
            "log=yes",
            "log=00",
            "log=0&a=1&b=1",
            "a=1&b=0",
            "a=0&b=1",
        ] {
            let request = format!(
                "GET /cond/index.html?{query} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
            );
            let (response, _) = h1_exchange(addr, &request).await;
            assert!(
                response.starts_with("HTTP/1.1 200 OK"),
                "{query}: {response}"
            );
        }
        let cond_text = wait_log_lines(&dir.path().join("cond.log"), 3).await;
        assert_eq!(cond_text.lines().count(), 3, "{cond_text:?}");
        let logged: Vec<&str> = cond_text
            .lines()
            .map(|line| line.split('|').nth(2).unwrap())
            .collect();
        assert_eq!(logged, ["1", "yes", "00"], "{cond_text:?}");
        let a_text = wait_log_lines(&dir.path().join("a.log"), 2).await;
        assert_eq!(a_text.lines().count(), 2, "{a_text:?}");
        assert!(a_text
            .lines()
            .all(|line| line.split('|').nth(3) == Some("1")));
        let b_text = wait_log_lines(&dir.path().join("b.log"), 2).await;
        assert_eq!(b_text.lines().count(), 2, "{b_text:?}");
        assert!(b_text
            .lines()
            .all(|line| line.split('|').nth(4) == Some("1")));
        let status_text = wait_log_lines(&dir.path().join("status.log"), 8).await;
        assert_eq!(status_text.lines().count(), 8, "{status_text:?}");
        let all_text = wait_log_lines(&dir.path().join("all.log"), 8).await;
        assert_eq!(all_text.lines().count(), 8, "{all_text:?}");

        // gzip: уровни 1 и 9 с маленьким буфером (несколько gzip members),
        // gzip без buffer — неявный буфер 64k, поэтому до остановки пуст.
        for _ in 0..5 {
            let request = "GET /gzip/index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
            let (response, _) = h1_exchange(addr, request).await;
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !std::fs::read(dir.path().join("g1.log")).unwrap().is_empty(),
            "buffer=128 должен был сброситься на 5-й строке"
        );
        assert!(
            std::fs::read(dir.path().join("gd.log")).unwrap().is_empty(),
            "gzip без buffer держит 64k в памяти до остановки"
        );

        // Два access_log на один путь и формат пишут две строки.
        let request = "GET /dup/index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n";
        let (response, _) = h1_exchange(addr, request).await;
        assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
        let dup_text = wait_log_lines(&dir.path().join("dup.log"), 2).await;
        assert_eq!(dup_text.lines().count(), 2, "{dup_text:?}");
        let lines: Vec<&str> = dup_text.lines().collect();
        assert_eq!(lines[0], lines[1]);
        assert!(lines[0].starts_with("200|/dup/index.html|"), "{dup_text:?}");

        shutdown.cancel();
        serve.await.unwrap();
        for path in [
            &dir.path().join("g1.log"),
            &dir.path().join("g9.log"),
            &dir.path().join("gd.log"),
        ] {
            let text = read_multi_gzip_log(path);
            assert_eq!(text.lines().count(), 5, "{}: {text:?}", path.display());
            assert!(
                text.lines()
                    .all(|line| line.starts_with("200|/gzip/index.html|")),
                "{}: {text:?}",
                path.display()
            );
        }
        // Условия независимы для каждого sink и не меняются после остановки.
        assert_eq!(
            std::fs::read_to_string(dir.path().join("cond.log"))
                .unwrap()
                .lines()
                .count(),
            3
        );
        assert_eq!(
            std::fs::read_to_string(dir.path().join("all.log"))
                .unwrap()
                .lines()
                .count(),
            8
        );
    }

    #[tokio::test]
    async fn nginx_access_log_buffered_concurrent_lines_stay_whole() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir(&root).unwrap();
        std::fs::write(root.join("index.html"), b"concurrent").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log_text = dir
            .path()
            .join("concurrent.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    log_format cc '$request_id|$status|$uri|$arg_n';
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        access_log "{log_text}" cc buffer=256;
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let mut tasks = tokio::task::JoinSet::new();
        for index in 0..24u32 {
            let request = format!(
                "GET /index.html?n={index} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"
            );
            tasks.spawn(async move { h1_exchange(addr, &request).await });
        }
        let mut completed = 0;
        while let Some(result) = tasks.join_next().await {
            let (response, _) = result.unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK"), "{response}");
            completed += 1;
        }
        assert_eq!(completed, 24);

        shutdown.cancel();
        serve.await.unwrap();
        let text = std::fs::read_to_string(dir.path().join("concurrent.log")).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 24, "{text:?}");
        let mut seen = std::collections::BTreeSet::new();
        for line in lines {
            let fields: Vec<&str> = line.split('|').collect();
            assert_eq!(fields.len(), 4, "склеенная строка: {line:?}");
            assert_eq!(fields[0].len(), 16, "{line:?}");
            assert!(fields[0].bytes().all(|byte| byte.is_ascii_hexdigit()));
            assert_eq!(fields[1], "200", "{line:?}");
            assert_eq!(fields[2], "/index.html", "{line:?}");
            let n: u32 = fields[3].parse().unwrap();
            assert!(n < 24, "{line:?}");
            assert!(seen.insert(n), "дубль строки {line:?}");
        }
        assert_eq!(seen.len(), 24);
    }

    #[tokio::test]
    async fn nginx_access_log_buffer_flushes_when_last_sink_is_dropped() {
        let dir = tempfile::tempdir().unwrap();
        let log_text = dir
            .path()
            .join("drop.log")
            .display()
            .to_string()
            .replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{}}
                http {{
                    log_format line '$status|$uri';
                    server {{
                        listen 127.0.0.1:9;
                        root t;
                        access_log "{log_text}" line buffer=1k;
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let sink = Arc::clone(&config.sites[0].reply.access_logs[0]);
        let snapshot = unit_log_snapshot(HeaderMap::new());
        let access = vars::AccessValues {
            status: 200,
            request_time: Duration::from_millis(1),
            body_bytes_sent: 2,
            bytes_sent: 3,
            sent_headers: HeaderMap::new(),
        };
        sink.write(&snapshot, &access);
        assert!(
            std::fs::read(dir.path().join("drop.log"))
                .unwrap()
                .is_empty(),
            "буфер ещё в памяти"
        );
        drop(sink);
        assert!(
            std::fs::read(dir.path().join("drop.log"))
                .unwrap()
                .is_empty(),
            "config ещё владеет sink"
        );
        drop(config);
        let text = std::fs::read_to_string(dir.path().join("drop.log")).unwrap();
        assert_eq!(text.trim_end(), "200|/stream", "{text:?}");
    }

    fn gzip_fixture(data: &[u8]) -> Vec<u8> {
        use std::io::Write as _;
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    async fn h1_parsed(addr: SocketAddr, request: &str) -> (StatusCode, HeaderMap, Vec<u8>) {
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let raw = tokio::time::timeout(Duration::from_secs(3), read_response(&mut client))
            .await
            .unwrap()
            .unwrap();
        split_http1_response(&raw)
    }

    fn header_values(headers: &HeaderMap, name: header::HeaderName) -> Vec<String> {
        headers
            .get_all(name)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    }

    /// Полный путь конфиг → сервер → HTTP/1.1 и HTTP/2: `expires`, `add_header`,
    /// `gunzip` и `gzip_static always` на потоковом большом файле.
    #[tokio::test]
    async fn expires_and_gunzip_work_over_http1_and_http2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("off")).unwrap();
        let plain = stream_pattern(128 * 1024 + 17);
        let compressed = gzip_fixture(&plain);
        for base in [&root, &root.join("off")] {
            std::fs::write(base.join("blob.bin"), &plain).unwrap();
            std::fs::write(base.join("blob.bin.gz"), &compressed).unwrap();
        }
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 1m;
                    gzip_static always;
                    gunzip on;
                    expires max;
                    add_header Cache-Control private;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /off/ {{ gunzip off; expires off; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // Нет Accept-Encoding: клиент не gzip-ok, статический .gz разжимается.
        let (status, headers, body) = h1_parsed(
            addr,
            "GET /blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "{headers:?}"
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(
            headers
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("Thu, 31 Dec 2037 23:55:55 GMT")
        );
        assert_eq!(
            header_values(&headers, header::CACHE_CONTROL),
            vec!["max-age=315360000".to_string(), "private".to_string()]
        );
        assert_eq!(body, plain);

        // Accept-Encoding: gzip и не-проксированный ответ — gunzip не вмешивается.
        let (status, headers, body) = h1_parsed(
            addr,
            "GET /blob.bin HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(compressed.len().to_string().as_str())
        );
        assert_eq!(body, compressed);

        // off: gzip_static always отдаёт .gz, но gunzip/expires выключены локально.
        let (status, headers, body) = h1_parsed(
            addr,
            "GET /off/blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip")
        );
        assert!(headers.get(header::EXPIRES).is_none());
        assert_eq!(body, compressed);

        // HEAD: те же заголовки без тела; CE/CL сняты, Expires остался.
        let (status, headers, body) = h1_parsed(
            addr,
            "HEAD /blob.bin HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "{headers:?}"
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none(), "{headers:?}");
        assert_eq!(
            headers
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("Thu, 31 Dec 2037 23:55:55 GMT")
        );
        assert!(body.is_empty());

        // 404 не входит в safe_status для expires/add_header.
        let (status, headers, _) = h1_parsed(
            addr,
            "GET /missing HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(headers.get(header::EXPIRES).is_none());
        assert!(headers.get(header::CACHE_CONTROL).is_none());

        // HTTP/2: то же соединение, потоковый .gz буферизуется и декодируется.
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let request = Request::builder()
            .method(Method::GET)
            .uri("/blob.bin")
            .body(())
            .unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(
            response
                .headers()
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("Thu, 31 Dec 2037 23:55:55 GMT")
        );
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        assert_eq!(received, plain);
        drop(client);

        shutdown.cancel();
        serve.await.unwrap();
    }

    /// Реальный chunked-ответ upstream через proxy_pass: gunzip собирает тело
    /// из потока, декодирует и меняет Content-Length/ETag; gzip_proxied any
    /// делает клиента gzip-ok и оставляет upstream-сжатие как есть.
    #[tokio::test]
    async fn gunzip_decodes_chunked_proxy_response_over_http1() {
        let plain = b"proxied gzip payload; ".repeat(120);
        let compressed = gzip_fixture(&plain);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let payload = compressed.clone();
        let upstream_task = tokio::spawn(async move {
            for _ in 0..3 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 4096];
                let _ = tokio::time::timeout(Duration::from_secs(2), socket.read(&mut buf)).await;
                let mut wire = Vec::new();
                wire.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nETag: \"up\"\r\nAccept-Ranges: bytes\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                );
                for chunk in payload.chunks(7) {
                    wire.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                    wire.extend_from_slice(chunk);
                    wire.extend_from_slice(b"\r\n");
                }
                wire.extend_from_slice(b"0\r\n\r\n");
                let _ = socket.write_all(&wire).await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 1m;
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 2s;
                    proxy_send_timeout 2s;
                    server {{
                        listen 127.0.0.1:0;
                        location /p/ {{ proxy_pass http://{upstream}; gunzip on; }}
                        location /gzipok/ {{ proxy_pass http://{upstream}; gunzip on; gzip_proxied any; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        for (request, decoded) in [
            (
                "GET /p/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
                true,
            ),
            (
                "GET /p/x HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
                true,
            ),
            (
                "GET /gzipok/x HTTP/1.1\r\nHost: t\r\nAccept-Encoding: gzip\r\nConnection: close\r\n\r\n",
                false,
            ),
        ] {
            let (status, headers, body) = h1_parsed(addr, request).await;
            assert_eq!(status, StatusCode::OK, "{request}");
            assert_eq!(
                headers
                    .get(header::ETAG)
                    .and_then(|value| value.to_str().ok()),
                Some(if decoded { "W/\"up\"" } else { "\"up\"" }),
                "{request}"
            );
            if decoded {
                assert!(headers.get(header::CONTENT_ENCODING).is_none(), "{headers:?}");
                assert!(headers.get(header::ACCEPT_RANGES).is_none(), "{headers:?}");
                assert_eq!(
                    headers
                        .get(header::CONTENT_LENGTH)
                        .and_then(|value| value.to_str().ok()),
                    Some(plain.len().to_string().as_str()),
                    "{request}"
                );
                assert_eq!(body, plain, "{request}");
            } else {
                assert_eq!(
                    headers
                        .get(header::CONTENT_ENCODING)
                        .and_then(|value| value.to_str().ok()),
                    Some("gzip"),
                    "{request}"
                );
                assert_eq!(body, compressed, "{request}");
            }
        }
        upstream_task.await.unwrap();
        shutdown.cancel();
        serve.await.unwrap();
    }

    fn h1_request(method: &str, target: &str, headers: &str) -> String {
        format!("{method} {target} HTTP/1.1\r\nHost: t\r\n{headers}Connection: close\r\n\r\n")
    }

    async fn h2_call(addr: SocketAddr, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let request = Request::builder().method(method).uri(uri).body(()).unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        let status = response.status();
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        (status, received)
    }

    #[tokio::test]
    async fn limit_except_enforces_methods_and_merges_outer_access_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for name in [
            "getonly",
            "postonly",
            "outerdeny",
            "below",
            "headonly",
            "basicloc",
            "outerauth",
            "offauth",
        ] {
            std::fs::write(root.join(name), b"ok").unwrap();
        }
        let users = dir.path().join("users.htpasswd");
        std::fs::write(&users, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let users_text = users.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location /getonly {{ limit_except GET {{ deny all; }} }}
                        location /postonly {{ limit_except POST {{ deny all; }} }}
                        location /outerdeny {{
                            deny all;
                            limit_except GET {{ allow all; }}
                        }}
                        location /below {{
                            allow all;
                            limit_except GET {{ deny all; }}
                        }}
                        location /headonly {{ limit_except HEAD {{ deny all; }} }}
                        location /basicloc {{
                            limit_except GET {{
                                auth_basic "inner realm";
                                auth_basic_user_file "{users_text}";
                            }}
                        }}
                        location /outerauth {{
                            auth_basic "outer realm";
                            auth_basic_user_file "{users_text}";
                            limit_except GET {{ }}
                        }}
                        location /offauth {{
                            auth_basic "outer realm";
                            auth_basic_user_file "{users_text}";
                            limit_except GET {{ auth_basic off; }}
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // --- HTTP/1.1
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/getonly", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ok");
        let (status, _, body) = h1_parsed(addr, &h1_request("HEAD", "/getonly", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
        for method in ["POST", "OPTIONS", "PUT", "DELETE", "PATCH"] {
            let (status, _, _) = h1_parsed(addr, &h1_request(method, "/getonly", "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} /getonly");
        }
        // Регистр имени метода не превращает его в GET, query и
        // percent-кодирование путь не меняют.
        let (status, _, _) = h1_parsed(addr, &h1_request("get", "/getonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "get /getonly");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/getonly?method=GET", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/getonly?method=POST", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ok");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/%67etonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "percent-encoded path");

        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/postonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("OPTIONS", "/postonly", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/postonly", "")).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "POST перечислен и проходит access"
        );

        // Внешний allow/deny действует на перечисленные методы, вложенный — на
        // остальные; собственные правила блока заменяют внешние целиком.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/below", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/below", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/outerdeny", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/outerdeny", "")).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // HEAD без GET ничего не освобождает.
        for method in ["GET", "HEAD", "POST"] {
            let (status, _, _) = h1_parsed(addr, &h1_request(method, "/headonly", "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{method} /headonly");
        }

        let auth = "Authorization: Basic YWxpY2U6cGFzc3dvcmQ=\r\n";
        let wrong = "Authorization: Basic YWxpY2U6d3Jvbmc=\r\n";
        // Basic из limit_except: GET/HEAD перечислены и проходят без него.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/basicloc", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h1_parsed(addr, &h1_request("HEAD", "/basicloc", "")).await;
        assert_eq!(status, StatusCode::OK);
        let (status, headers, _) = h1_parsed(addr, &h1_request("POST", "/basicloc", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Basic realm=\"inner realm\"")
        );
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/basicloc", auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/basicloc", wrong)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("OPTIONS", "/basicloc", auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // Внешний auth_basic наследуется вложенным блоком, даже пустым.
        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/outerauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers
                .get(header::WWW_AUTHENTICATE)
                .and_then(|value| value.to_str().ok()),
            Some("Basic realm=\"outer realm\"")
        );
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/outerauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/outerauth", auth)).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/outerauth", auth)).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // auth_basic off во вложенном блоке отключает Basic только для
        // не-перечисленных методов, внешний конфиг для GET/HEAD остаётся.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/offauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("HEAD", "/offauth", "")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/offauth", "")).await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED);

        // --- HTTP/2 с тем же конфигом (listen ... http2)
        let (status, _) = h2_call(addr, Method::GET, "/getonly").await;
        assert_eq!(status, StatusCode::OK, "h2 GET /getonly");
        let (status, _) = h2_call(addr, Method::POST, "/getonly").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "h2 POST /getonly");
        let (status, _) = h2_call(addr, Method::GET, "/outerdeny").await;
        assert_eq!(status, StatusCode::FORBIDDEN, "h2 GET /outerdeny");
        let (status, _) = h2_call(addr, Method::POST, "/outerdeny").await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "h2 POST /outerdeny");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn internal_location_hides_external_requests_and_allows_internal_redirects_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        for (name, body) in [
            ("public", "public-body"),
            ("private", "secret-body"),
            ("guarded", "guarded-body"),
            ("auth-internal", "auth-internal-body"),
            ("locked", "locked-body"),
            ("private-limit", "limit-internal-body"),
        ] {
            std::fs::write(root.join(name), body).unwrap();
        }
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        rewrite ^/server-go$ /private last;
                        rewrite ^/server-go-break$ /private break;
                        location /public {{ }}
                        location /private {{ internal; }}
                        location /hop {{ internal; rewrite ^ /private last; }}
                        location /go {{ rewrite ^ /private last; }}
                        location /go-chain {{ rewrite ^ /hop last; }}
                        location /go-post {{ rewrite ^ /private last; }}
                        location /locked {{ internal; deny all; }}
                        location /go-locked {{ rewrite ^ /locked last; }}
                        location /private-limit {{
                            internal;
                            limit_except GET {{ deny all; }}
                        }}
                        location /go-limit {{ rewrite ^ /private-limit last; }}
                        location /guarded {{ auth_request /auth-internal; }}
                        location /auth-internal {{ internal; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        // --- HTTP/1.1: внешний запрос в internal-location — 404 при любом методе.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/public", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"public-body");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/private", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");
        for method in ["GET", "HEAD", "POST", "OPTIONS", "PUT", "FOO"] {
            let (status, _, body) = h1_parsed(addr, &h1_request(method, "/private", "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} /private");
            assert_ne!(body, b"secret-body", "{method} /private");
        }
        // query, percent-кодирование пути и заголовки не делают запрос внутренним.
        for target in [
            "/private?x=1",
            "/%70rivate",
            "/privat%65",
            "/private%2fsecret",
        ] {
            let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{target}");
        }
        let spoof = "X-Accel-Redirect: /private\r\nX-Internal-Request: 1\r\nX-Rewrite-URL: /private\r\nX-Original-URL: /private\r\nX-Forwarded-Uri: /go\r\n";
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/private", spoof)).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");

        // rewrite ... last — внутренний redirect: internal-location доступен.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go-chain", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        // rewrite на уровне server тоже помечает запрос внутренним, как
        // ngx_http_script_regex_end_code (и last, и break).
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/server-go", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/server-go-break", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/go-post", "")).await;
        assert_eq!(
            status,
            StatusCode::METHOD_NOT_ALLOWED,
            "internal-location доступен POST после redirect"
        );

        // Access-фаза после redirect всё ещё работает, а internal проверяется до неё.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/locked", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/go-locked", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // limit_except применяется и после внутреннего redirect.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go-limit", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"limit-internal-body");
        let (status, _, _) = h1_parsed(addr, &h1_request("POST", "/go-limit", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/private-limit", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // auth_request — внутренний подзапрос: его цель с internal; внешний
        // клиент по тому же URI всё равно получает 404.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/guarded", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"guarded-body");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/auth-internal", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        // --- HTTP/2
        let (status, body) = h2_call(addr, Method::GET, "/public").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"public-body");
        let (status, body) = h2_call(addr, Method::GET, "/private").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");
        let (status, body) = h2_call(addr, Method::GET, "/go").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, _) = h2_call(addr, Method::GET, "/go-limit").await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = h2_call(addr, Method::POST, "/go-limit").await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        shutdown.cancel();
        serve.await.unwrap();
    }

    async fn h3_call(config: &Config, method: Method, uri: &str) -> (StatusCode, Vec<u8>) {
        use http_body_util::BodyExt as _;
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder().method(method).uri(uri).body(()).unwrap();
        let (response, _fields) = answer_h3_inner(
            request,
            Bytes::new(),
            7,
            peer,
            local,
            config,
            &config.sites,
            &live,
        )
        .await;
        let status = response.status();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, body)
    }

    #[tokio::test]
    async fn internal_and_limit_except_apply_to_http3_answer_path() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("private"), b"secret-body").unwrap();
        std::fs::write(root.join("getonly"), b"ok").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /getonly {{ limit_except GET {{ deny all; }} }}
                        location /private {{ internal; }}
                        location /go {{ rewrite ^ /private last; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();

        let (status, body) = h3_call(&config, Method::GET, "/private").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"secret-body");
        let (status, _) = h3_call(&config, Method::POST, "/private").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        let (status, body) = h3_call(&config, Method::GET, "/go").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"secret-body");
        let (status, body) = h3_call(&config, Method::GET, "/getonly").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ok");
        let (status, _) = h3_call(&config, Method::POST, "/getonly").await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }

    /// Мини-бэкенд для auth-подзапроса: выбирает ответ по X-Want клиента и
    /// всегда закрывает соединение, поэтому каждый вызов считается отдельно.
    async fn auth_set_backend(hits: Arc<AtomicU32>) -> (SocketAddr, tokio::task::JoinHandle<()>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let hits = Arc::clone(&hits);
                tokio::spawn(async move {
                    let mut seen = Vec::new();
                    let mut chunk = [0u8; 2048];
                    let end = loop {
                        let Ok(n) = socket.read(&mut chunk).await else {
                            return;
                        };
                        if n == 0 {
                            return;
                        }
                        seen.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos;
                        }
                        if seen.len() > 64 * 1024 {
                            return;
                        }
                    };
                    let head = String::from_utf8_lossy(&seen[..end]).to_ascii_lowercase();
                    hits.fetch_add(1, Ordering::Relaxed);
                    let reply = if head.contains("\r\nx-want: 401") {
                        "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\nWWW-Authenticate: Bearer realm=\"auth-set\", error=\"invalid_token\"\r\nX-User: denied-user-canary\r\nX-Reason: expired-token-canary\r\n\r\n"
                    } else if head.contains("\r\nx-want: 403") {
                        "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\nX-User: forbidden-user-canary\r\nX-Reason: forbidden-reason-canary\r\n\r\n"
                    } else {
                        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\nX-User: alice-from-auth\r\nX-Role: editor-from-auth\r\nSet-Cookie: authsession=canary-cookie-token; HttpOnly\r\n\r\n"
                    };
                    let _ = socket.write_all(reply.as_bytes()).await;
                });
            }
        });
        (addr, task)
    }

    #[tokio::test]
    async fn auth_request_set_captures_2xx_and_401_403_into_headers_and_access_log() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.html"), b"allowed-body").unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let log = dir.path().join("auth-set.log");
        let log_text = log.display().to_string().replace('\\', "/");
        let hits = Arc::new(AtomicU32::new(0));
        let (backend, backend_task) = auth_set_backend(Arc::clone(&hits)).await;
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    proxy_connect_timeout 1s;
                    proxy_read_timeout 1s;
                    proxy_send_timeout 1s;
                    log_format authset '$auth_user|$auth_status|$auth_cookie|$auth_role|$auth_chain|$auth_reason|$auth_bounce';
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        if ($arg_early_server = 1) {{ return 200 "server[$auth_user]"; }}
                        location / {{
                            set $auth_user "rewrite-before-auth";
                            auth_request /auth;
                            auth_request_set $auth_user $upstream_http_x_user;
                            auth_request_set $auth_status $upstream_status;
                            auth_request_set $auth_cookie $upstream_http_set_cookie;
                            auth_request_set $auth_role $upstream_http_x_role;
                            auth_request_set $auth_chain "$auth_user:$auth_role:$auth_status";
                            auth_request_set $auth_reason $upstream_http_x_reason;
                            auth_request_set $auth_bounce "$auth_user";
                            auth_request_set $auth_bounce "$auth_bounce+second";
                            add_header X-Auth-User $auth_user always;
                            add_header X-Auth-Status $auth_status always;
                            add_header X-Auth-Reason $auth_reason always;
                            add_header X-Auth-Chain $auth_chain always;
                            add_header X-Auth-Bounce $auth_bounce always;
                            access_log "{log_text}" authset;
                        }}
                        location = /auth {{
                            internal;
                            proxy_pass http://{backend};
                        }}
                        location = /early {{
                            auth_request /auth;
                            auth_request_set $early_user $upstream_http_x_user;
                            add_header X-Early $early_user always;
                            return 200 "[$early_user]";
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/", "X-Want: 200\r\n")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allowed-body");
        assert_eq!(
            headers.get("x-auth-user").unwrap().to_str().unwrap(),
            "alice-from-auth"
        );
        assert_eq!(
            headers.get("x-auth-status").unwrap().to_str().unwrap(),
            "200"
        );
        assert_eq!(
            headers.get("x-auth-chain").unwrap().to_str().unwrap(),
            "alice-from-auth:editor-from-auth:200"
        );
        assert_eq!(
            headers.get("x-auth-bounce").unwrap().to_str().unwrap(),
            "alice-from-auth+second"
        );
        assert!(headers
            .get("x-auth-reason")
            .map(|value| value.is_empty())
            .unwrap_or(true));
        assert!(headers.get(header::SET_COOKIE).is_none());
        // ROUTE-03: GET / — index-модуль делает внутренний redirect на
        // /index.html; access-фаза (включая auth_request) выполняется заново.
        assert_eq!(hits.load(Ordering::Relaxed), 2);

        let (status, headers, _) =
            h1_parsed(addr, &h1_request("GET", "/", "X-Want: 401\r\n")).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            headers
                .get(header::WWW_AUTHENTICATE)
                .unwrap()
                .to_str()
                .unwrap(),
            "Bearer realm=\"auth-set\", error=\"invalid_token\""
        );
        assert_eq!(
            headers.get("x-auth-user").unwrap().to_str().unwrap(),
            "denied-user-canary"
        );
        assert_eq!(
            headers.get("x-auth-reason").unwrap().to_str().unwrap(),
            "expired-token-canary"
        );
        assert_eq!(
            headers.get("x-auth-status").unwrap().to_str().unwrap(),
            "401"
        );
        assert_eq!(
            headers.get("x-auth-chain").unwrap().to_str().unwrap(),
            "denied-user-canary::401"
        );
        // 401 останавливает запрос в access-фазе, до index-модуля.
        assert_eq!(hits.load(Ordering::Relaxed), 3);

        let (status, headers, _) =
            h1_parsed(addr, &h1_request("GET", "/", "X-Want: 403\r\n")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(headers.get(header::WWW_AUTHENTICATE).is_none());
        assert_eq!(
            headers.get("x-auth-user").unwrap().to_str().unwrap(),
            "forbidden-user-canary"
        );
        assert_eq!(
            headers.get("x-auth-reason").unwrap().to_str().unwrap(),
            "forbidden-reason-canary"
        );
        assert_eq!(
            headers.get("x-auth-status").unwrap().to_str().unwrap(),
            "403"
        );
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // Один и тот же снимок значений доступен лог-фазе, включая 401/403.
        let logged = std::fs::read_to_string(&log).unwrap();
        let lines: Vec<&str> = logged.lines().collect();
        assert_eq!(lines.len(), 3, "{logged}");
        assert_eq!(
            lines[0],
            "alice-from-auth|200|authsession=canary-cookie-token; HttpOnly|editor-from-auth|alice-from-auth:editor-from-auth:200|-|alice-from-auth+second"
        );
        assert_eq!(
            lines[1],
            "denied-user-canary|401|-|-|denied-user-canary::401|expired-token-canary|denied-user-canary+second"
        );
        assert_eq!(
            lines[2],
            "forbidden-user-canary|403|-|-|forbidden-user-canary::403|forbidden-reason-canary|forbidden-user-canary+second"
        );

        // return/rewrite идут до access/auth: значение ещё не присвоено, а сам
        // auth-подзапрос для этого location не отправляется.
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/early", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"[]");
        assert!(headers
            .get("x-early")
            .map(|value| value.is_empty())
            .unwrap_or(true));
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // return из server rewrite (через if) тоже до access/auth.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/?early_server=1", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"server[]");
        assert_eq!(hits.load(Ordering::Relaxed), 4);

        // Тот же auth_request_set на HTTP/2.
        let (status, body) = h2_call(addr, Method::GET, "/").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allowed-body");
        assert_eq!(hits.load(Ordering::Relaxed), 6);

        shutdown.cancel();
        serve.await.unwrap();
        backend_task.abort();
    }

    fn slash_text(path: &std::path::Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    async fn bind_conf_server(
        config: crate::config::Config,
    ) -> (
        SocketAddr,
        tokio_util::sync::CancellationToken,
        tokio::task::JoinHandle<()>,
    ) {
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });
        (addr, shutdown, serve)
    }

    #[tokio::test]
    async fn route01_if_operators_truthiness_file_tests_and_captures_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        for sub in ["ft", "fx", "fn", "fe", "fp", "al"] {
            std::fs::create_dir_all(root.join(sub)).unwrap();
        }
        let alias = dir.path().join("aliased");
        std::fs::create_dir_all(alias.join("data.txt").parent().unwrap()).unwrap();
        std::fs::write(root.join("ft").join("file.txt"), b"file").unwrap();
        std::fs::create_dir_all(root.join("ft").join("sub")).unwrap();
        std::fs::write(root.join("fx").join("plain.txt"), b"plain").unwrap();
        let exec_name = if cfg!(windows) { "tool.exe" } else { "tool.sh" };
        let exec_path = root.join("fx").join(exec_name);
        std::fs::write(&exec_path, b"#!/bin/sh\nexit 0\n").unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mut perms = std::fs::metadata(&exec_path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&exec_path, perms).unwrap();
        }
        std::fs::write(root.join("fn").join("file"), b"x").unwrap();
        std::fs::create_dir_all(root.join("fe").join("dir")).unwrap();
        std::fs::write(root.join("fe").join("file"), b"x").unwrap();
        std::fs::write(root.join("fp").join("file.txt"), b"x").unwrap();
        std::fs::write(root.join("al").join("data.txt"), b"x").unwrap();
        std::fs::write(alias.join("data.txt"), b"x").unwrap();
        let literal = root.join("literal file.txt");
        std::fs::write(&literal, b"x").unwrap();

        let root_text = slash_text(&root);
        let alias_text = slash_text(&alias);
        let literal_text = slash_text(&literal);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location = /truthy {{
                            if ($arg_x) {{ return 200 "truthy:$arg_x"; }}
                            return 200 falsy;
                        }}
                        location = /eq {{
                            if ($arg_a = $arg_b) {{ return 200 equal; }}
                            if ($arg_a != $arg_b) {{ return 200 different; }}
                            return 200 none;
                        }}
                        location = /re {{
                            if ($arg_s ~ "^/Foo/(.*)$") {{ return 200 "cs:$1"; }}
                            if ($arg_s ~* "^/foo/(.*)$") {{ return 200 "ci:$1"; }}
                            return 200 no;
                        }}
                        location = /negative {{
                            if ($arg_s !~* "^abc") {{ return 200 "not-ci"; }}
                            if ($arg_s !~ "^ABC") {{ return 200 "not-cs"; }}
                            return 200 matched;
                        }}
                        location = /cap {{
                            if ($arg_s ~ "^([a-z]+)-([0-9]+)$") {{
                                set $a $1;
                                set $b $2;
                                return 200 "$a|$b|$1";
                            }}
                            return 200 nobody;
                        }}
                        location = /capneg {{
                            if ($arg_s ~ "^(x)$") {{ set $dummy $1; }}
                            if ($arg_s !~ "^(x)$") {{ return 200 "[$1]"; }}
                            return 200 matched;
                        }}
                        location /ft/ {{
                            if (-f $request_filename) {{ return 200 "file"; }}
                            if (-d $request_filename) {{ return 200 "dir"; }}
                            if (-e $request_filename) {{ return 200 "exists"; }}
                            return 200 none;
                        }}
                        location /fx/ {{
                            if (-x $request_filename) {{ return 200 exec; }}
                            if (!-x $request_filename) {{ return 200 noexec; }}
                            return 200 weird;
                        }}
                        location /fn/ {{
                            if (!-f $request_filename) {{ return 200 notfile; }}
                            return 200 isfile;
                        }}
                        location /fe/ {{
                            if (-d $request_filename) {{ return 200 dir; }}
                            if (-e $request_filename) {{ return 200 exists; }}
                            return 200 none;
                        }}
                        location /fp/ {{
                            set $probe "$document_root/fp/file.txt";
                            if (-f $probe) {{ return 200 templated; }}
                            return 200 no;
                        }}
                        location = /literal {{
                            if (-f "{literal_text}") {{ return 200 literal-yes; }}
                            return 200 literal-no;
                        }}
                        location /al/ {{
                            alias "{alias_text}/";
                            if (-f $request_filename) {{ return 200 "alias-file"; }}
                            if (!-f $request_filename) {{ return 200 "alias-no"; }}
                            return 200 alias-other;
                        }}
                        location / {{
                            if (-e $request_filename) {{ return 200 "root-exists"; }}
                            return 200 "root-missing";
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let get = |target: &'static str| h1_request("GET", target, "");
        let (status, _, body) = h1_parsed(addr, &get("/truthy?x=1")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"truthy:1");
        for target in ["/truthy", "/truthy?x=0", "/truthy?x="] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::OK, "{target}");
            assert_eq!(body, b"falsy", "{target}");
        }
        let (_, _, body) = h1_parsed(addr, &get("/eq?a=one&b=one")).await;
        assert_eq!(body, b"equal");
        let (_, _, body) = h1_parsed(addr, &get("/eq?a=one&b=two")).await;
        assert_eq!(body, b"different");
        let (_, _, body) = h1_parsed(addr, &get("/eq?a=one")).await;
        assert_eq!(body, b"different");
        let (_, _, body) = h1_parsed(addr, &get("/re?s=/Foo/abc")).await;
        assert_eq!(body, b"cs:abc");
        let (_, _, body) = h1_parsed(addr, &get("/re?s=/foo/abc")).await;
        assert_eq!(body, b"ci:abc");
        let (_, _, body) = h1_parsed(addr, &get("/re?s=/bar/abc")).await;
        assert_eq!(body, b"no");
        let (_, _, body) = h1_parsed(addr, &get("/negative?s=ABC")).await;
        assert_eq!(body, b"matched");
        let (_, _, body) = h1_parsed(addr, &get("/negative?s=abc")).await;
        assert_eq!(body, b"not-cs");
        let (_, _, body) = h1_parsed(addr, &get("/negative?s=xyz")).await;
        assert_eq!(body, b"not-ci");
        let (_, _, body) = h1_parsed(addr, &get("/cap?s=abc-42")).await;
        assert_eq!(body, b"abc|42|abc");
        let (_, _, body) = h1_parsed(addr, &get("/capneg?s=y")).await;
        assert_eq!(body, b"[]");

        let (_, _, body) = h1_parsed(addr, &get("/ft/file.txt")).await;
        assert_eq!(body, b"file");
        let (_, _, body) = h1_parsed(addr, &get("/ft/sub")).await;
        assert_eq!(body, b"dir");
        let (_, _, body) = h1_parsed(addr, &get("/ft/missing")).await;
        assert_eq!(body, b"none");
        let (_, _, body) = h1_parsed(addr, &get("/fx/plain.txt")).await;
        assert_eq!(body, b"noexec");
        let exec_request = format!("/fx/{exec_name}");
        let (_, _, body) = h1_parsed(addr, &h1_request("GET", &exec_request, "")).await;
        assert_eq!(body, b"exec", "{exec_request}");
        let (_, _, body) = h1_parsed(addr, &get("/fn/file")).await;
        assert_eq!(body, b"isfile");
        let (_, _, body) = h1_parsed(addr, &get("/fn/missing")).await;
        assert_eq!(body, b"notfile");
        let (_, _, body) = h1_parsed(addr, &get("/fe/dir")).await;
        assert_eq!(body, b"dir");
        let (_, _, body) = h1_parsed(addr, &get("/fe/file")).await;
        assert_eq!(body, b"exists");
        let (_, _, body) = h1_parsed(addr, &get("/fe/missing")).await;
        assert_eq!(body, b"none");
        let (_, _, body) = h1_parsed(addr, &get("/fp/anything")).await;
        assert_eq!(body, b"templated");
        let (_, _, body) = h1_parsed(addr, &get("/literal")).await;
        assert_eq!(body, b"literal-yes");
        let (_, _, body) = h1_parsed(addr, &get("/al/data.txt")).await;
        assert_eq!(body, b"alias-file");
        let (_, _, body) = h1_parsed(addr, &get("/al/missing.txt")).await;
        assert_eq!(body, b"alias-no");
        let (_, _, body) = h1_parsed(addr, &get("/nope")).await;
        assert_eq!(body, b"root-missing");

        // HTTP/2 использует тот же rewrite/if runtime.
        let (status, body) = h2_call(addr, Method::GET, "/truthy?x=h2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"truthy:h2");
        let (status, body) = h2_call(addr, Method::GET, "/ft/file.txt").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"file");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_rewrite_flags_query_redirects_and_if_interactions() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("plain.txt"), b"PLAIN").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    absolute_redirect off;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        rewrite ^/srvlast$ /echo/server-last last;
                        rewrite ^/srvbreak$ /echo/server-break break;
                        rewrite ^/srvstop$ /echo/srv-stop last;
                        rewrite ^/srvstop$ /echo/second-server last;
                        rewrite ^/srvbreak$ /echo/second-break last;
                        location /echo {{
                            return 200 "$uri|$args|$request_uri|$is_args";
                        }}
                        location = /flag {{ return 200 "$flag"; }}
                        location = /r1 {{ rewrite ^/r1$ /echo last; }}
                        location = /r2 {{ rewrite ^/r2$ /echo?c=3 last; }}
                        location = /r3 {{ rewrite ^/r3$ /echo?c=3? last; }}
                        location = /r4 {{ rewrite ^/r4$ /echo? last; }}
                        location = /r5 {{ rewrite ^/r5$ /echo?c=3&d=4 last; }}
                        location /r6/ {{
                            rewrite ^/r6/([a-z]+)$ /echo/$1-$arg_x last;
                        }}
                        location = /only {{ rewrite ^/only$ /echo/only last; }}
                        location = /rno {{
                            rewrite ^/only$ /echo/bad last;
                            return 200 nomatch;
                        }}
                        location = /nomatch {{
                            rewrite ^/never$ /echo/bad last;
                            return 200 stayed;
                        }}
                        location = /brk {{
                            rewrite ^/brk$ /plain.txt break;
                            rewrite ^ /echo/notlast last;
                            add_header X-Final-Uri $uri always;
                        }}
                        location = /brkif {{
                            if ($arg_stop = 1) {{ break; }}
                            return 200 "after";
                        }}
                        location = /laststop {{
                            rewrite ^/laststop$ /echo/first last;
                            rewrite ^ /echo/second last;
                        }}
                        location = /red1 {{ rewrite ^/red1$ /target redirect; }}
                        location = /red2 {{ rewrite ^/red2$ /target?x=5 redirect; }}
                        location = /red3 {{ rewrite ^/red3$ /target?x=5? redirect; }}
                        location = /red4 {{ rewrite ^/red4$ /target? redirect; }}
                        location = /red5 {{ rewrite ^/red5$ /target permanent; }}
                        location = /red6 {{
                            rewrite ^/red6$ "https://example.test/p?q=1" redirect;
                        }}
                        location = /red7 {{ rewrite ^/red7$ http://example.test/auto; }}
                        location = /red8 {{ rewrite ^/red8$ $scheme://$host/auto2; }}
                        location = /red9 {{ rewrite ^/red9$ //example.test/proto redirect; }}
                        location = /ifrw {{
                            if ($arg_go = 1) {{ rewrite ^/ifrw$ /echo/ifgo last; }}
                            return 200 "no-if";
                        }}
                        location = /ifset {{
                            set $flag base;
                            if ($arg_go = 1) {{ set $flag changed; }}
                            return 200 "$flag";
                        }}
                        location = /ifsetlast {{
                            set $flag before;
                            if ($arg_go = 1) {{
                                set $flag after;
                                rewrite ^/ifsetlast$ /flag last;
                            }}
                            return 200 "$flag";
                        }}
                        location / {{ return 200 fallback; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let ask_text = |target: &str| {
            let request = h1_request("GET", target, "");
            async move {
                let (status, headers, body) = h1_parsed(addr, &request).await;
                (status, headers, String::from_utf8(body).unwrap())
            }
        };

        let (status, _, body) = ask_text("/r1?a=1&b=2").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "/echo|a=1&b=2|/r1?a=1&b=2|?");
        let (_, _, body) = ask_text("/r1").await;
        assert_eq!(body, "/echo||/r1|");
        let (_, _, body) = ask_text("/r2?a=1").await;
        assert_eq!(body, "/echo|c=3&a=1|/r2?a=1|?");
        let (_, _, body) = ask_text("/r3?a=1").await;
        assert_eq!(body, "/echo|c=3|/r3?a=1|?");
        let (_, _, body) = ask_text("/r4?a=1").await;
        assert_eq!(body, "/echo||/r4?a=1|");
        let (_, _, body) = ask_text("/r5?a=1").await;
        assert_eq!(body, "/echo|c=3&d=4&a=1|/r5?a=1|?");
        let (_, _, body) = ask_text("/r6/foo?x=7&y=8").await;
        assert_eq!(body, "/echo/foo-7|x=7&y=8|/r6/foo?x=7&y=8|?");
        // regex видит только URI (не args), args не влияют на match
        let (_, _, body) = ask_text("/only?x=/other").await;
        assert_eq!(body, "/echo/only|x=/other|/only?x=/other|?");
        let (_, _, body) = ask_text("/rno?x=/only").await;
        assert_eq!(body, "nomatch");
        let (_, _, body) = ask_text("/nomatch").await;
        assert_eq!(body, "stayed");
        let (_, _, body) = ask_text("/laststop").await;
        assert_eq!(body, "/echo/first||/laststop|");

        // break: последующие rewrite не выполняются, location не меняется,
        // но URI и add_header видят новый путь.
        let (status, headers, body) = ask_text("/brk").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "PLAIN");
        assert_eq!(
            headers.get("x-final-uri").and_then(|v| v.to_str().ok()),
            Some("/plain.txt")
        );
        // break внутри if останавливает весь script location (дальше return не идёт)
        let (status, _, body) = ask_text("/brkif?stop=1").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, "after");
        let (_, _, body) = ask_text("/brkif").await;
        assert_eq!(body, "after");

        // server-level rewrite: last/break меняют URI до выбора location,
        // первый сработавший останавливает остальные server-rewrite.
        let (_, _, body) = ask_text("/srvlast").await;
        assert_eq!(body, "/echo/server-last||/srvlast|");
        let (_, _, body) = ask_text("/srvbreak").await;
        assert_eq!(body, "/echo/server-break||/srvbreak|");
        let (_, _, body) = ask_text("/srvstop").await;
        assert_eq!(body, "/echo/srv-stop||/srvstop|");

        // redirect 302/301, query-правила и абсолютные/схемо-относительные URL
        let redirect = |target: &str| {
            let request = h1_request("GET", target, "");
            async move {
                let (status, headers, _) = h1_parsed(addr, &request).await;
                (
                    status,
                    headers
                        .get(header::LOCATION)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_string),
                )
            }
        };
        assert_eq!(
            redirect("/red1?a=1").await,
            (StatusCode::FOUND, Some("/target?a=1".to_string()))
        );
        assert_eq!(
            redirect("/red2?a=1").await,
            (StatusCode::FOUND, Some("/target?x=5&a=1".to_string()))
        );
        assert_eq!(
            redirect("/red3?a=1").await,
            (StatusCode::FOUND, Some("/target?x=5".to_string()))
        );
        assert_eq!(
            redirect("/red4?a=1").await,
            (StatusCode::FOUND, Some("/target".to_string()))
        );
        assert_eq!(
            redirect("/red5?a=1").await,
            (
                StatusCode::MOVED_PERMANENTLY,
                Some("/target?a=1".to_string())
            )
        );
        assert_eq!(
            redirect("/red6?a=1").await,
            (
                StatusCode::FOUND,
                Some("https://example.test/p?q=1&a=1".to_string())
            )
        );
        assert_eq!(
            redirect("/red7?z=9").await,
            (
                StatusCode::FOUND,
                Some("http://example.test/auto?z=9".to_string())
            )
        );
        assert_eq!(
            redirect("/red8").await,
            (StatusCode::FOUND, Some("http://t/auto2".to_string()))
        );
        assert_eq!(
            redirect("/red9").await,
            (StatusCode::FOUND, Some("//example.test/proto".to_string()))
        );

        // if + rewrite/return/set/break
        let (_, _, body) = ask_text("/ifrw?go=1").await;
        assert_eq!(body, "/echo/ifgo|go=1|/ifrw?go=1|?");
        let (_, _, body) = ask_text("/ifrw").await;
        assert_eq!(body, "no-if");
        let (_, _, body) = ask_text("/ifset").await;
        assert_eq!(body, "base");
        let (_, _, body) = ask_text("/ifset?go=1").await;
        assert_eq!(body, "changed");
        let (_, _, body) = ask_text("/ifsetlast?go=1").await;
        assert_eq!(body, "after");
        let (_, _, body) = ask_text("/ifsetlast").await;
        assert_eq!(body, "before");

        // HTTP/2: rewrite last + query handling
        let (status, body) = h2_call(addr, Method::GET, "/r2?a=1").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo|c=3&a=1|/r2?a=1|?");
        let (status, body) = h2_call(addr, Method::GET, "/brk").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"PLAIN");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_rewrite_cycle_limit_break_and_server_hop_accounting() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("loopbreak"), b"BROKEN").unwrap();
        let root_text = slash_text(&root);
        let mut locations = String::new();
        for step in 0..11 {
            locations.push_str(&format!(
                "location = /c{step} {{ rewrite ^/c{step}$ /c{} last; }}\n",
                step + 1
            ));
        }
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        rewrite ^/srv-hop$ /c1 last;
                        rewrite ^/srv-short$ /c2 last;
                        {locations}
                        location = /c11 {{ return 200 chain-done; }}
                        location = /loop {{ rewrite ^ /loop last; }}
                        location = /loop2 {{ rewrite ^ /loop3 last; }}
                        location = /loop3 {{ rewrite ^ /loop2 last; }}
                        location = /loopbreak {{ rewrite ^/loopbreak$ /loopbreak break; }}
                        location = /gonematch {{ rewrite ^/gonematch$ /missing-location last; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // 10 внутренних переходов разрешены, 11-й — 500 (nginx uri_changes).
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/c1", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"chain-done");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/c0", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/srv-short", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"chain-done");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/srv-hop", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        // Циклы (включая взаимный) ограничены и возвращают 500, не зависая.
        for target in ["/loop", "/loop2"] {
            let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{target}");
        }
        // break не перезапускает поиск location: тот же location отдаёт файл.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/loopbreak", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"BROKEN");
        // last в несуществующий location — 404.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/gonematch", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // HTTP/2 на том же лимите
        let (status, _) = h2_call(addr, Method::GET, "/loop").await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_rewrite_log_writes_sanitized_debug_and_cycle_error_to_error_log() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let error_log = dir.path().join("error.log");
        let root_text = slash_text(&root);
        let log_text = slash_text(&error_log);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                error_log "{log_text}" debug;
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        rewrite_log on;
                        location = /old {{
                            rewrite ^/old$ /echo?token=$arg_token last;
                        }}
                        location = /leak {{
                            rewrite ^/leak$ /echo/$arg_token last;
                        }}
                        location = /off {{
                            rewrite_log off;
                            rewrite ^/off$ /echo/off last;
                        }}
                        location = /loop {{ rewrite ^ /loop last; }}
                        location /echo {{ return 200 "$uri|$args"; }}
                        location / {{ return 200 root; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        use tracing_subscriber::layer::SubscriberExt as _;
        let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
        let _guard = tracing::subscriber::set_default(subscriber);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/old?token=topsecret", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo|token=topsecret&token=topsecret");
        let after_old = std::fs::read_to_string(&error_log).unwrap();
        assert!(after_old.contains("rewrite"), "{after_old}");
        assert!(after_old.contains("/old"), "{after_old}");
        assert!(!after_old.contains("topsecret"), "{after_old}");
        let rewrite_lines = |text: &str| {
            text.lines()
                .filter(|line| line.contains("rewrite \""))
                .count()
        };
        let before_off = rewrite_lines(&after_old);
        assert!(before_off >= 1, "{after_old}");

        // rewrite_log off в location перекрывает server on: новых rewrite-строк нет.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/off", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo/off|");
        let after_off = std::fs::read_to_string(&error_log).unwrap();
        assert_eq!(rewrite_lines(&after_off), before_off, "{after_off}");

        // Секрет из args не попадает в лог, даже если он попал в URI.
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/leak?token=topsecret", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"/echo/topsecret|token=topsecret");
        let after_leak = std::fs::read_to_string(&error_log).unwrap();
        let text = after_leak.clone();
        assert!(text.contains("<redacted>"), "{after_leak}");
        assert!(!text.contains("topsecret"), "{after_leak}");

        // Цикл пишет nginx-подобную ошибку в error_log и отвечает 500.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/loop", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        let after_loop = std::fs::read_to_string(&error_log).unwrap();
        assert!(
            after_loop.contains("rewrite or internal redirection cycle"),
            "{after_loop}"
        );
        assert!(!after_loop.contains("topsecret"), "{after_loop}");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route02_internal_redirect_preserves_post_method_body_and_args() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root_text = slash_text(&root);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        type Seen = Option<(String, String, Vec<u8>)>;
        let seen: Arc<Mutex<Seen>> = Arc::new(Mutex::new(None));
        let seen_task = Arc::clone(&seen);
        let upstream_task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
                    break pos;
                }
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    return;
                }
                buf.extend_from_slice(&tmp[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
            let mut lines = head.split("\r\n");
            let request_line = lines.next().unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let target = parts.next().unwrap_or("").to_string();
            let len = lines
                .filter_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .next()
                .unwrap_or(0);
            while buf.len() < header_end + 4 + len {
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                buf.extend_from_slice(&tmp[..n]);
            }
            let body = buf[header_end + 4..header_end + 4 + len].to_vec();
            *seen_task.lock().unwrap() = Some((method, target, body.clone()));
            let reply = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            socket.write_all(reply.as_bytes()).await.unwrap();
            socket.write_all(&body).await.unwrap();
        });

        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location = /go-post {{ rewrite ^/go-post$ /echo last; }}
                        location = /echo {{ proxy_pass http://{upstream}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let payload = "payload-123";
        let request = format!(
            "POST /go-post?x=1 HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (status, _, body) = h1_parsed(addr, &request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, payload.as_bytes());
        let seen = seen
            .lock()
            .unwrap()
            .clone()
            .expect("upstream не получил запрос");
        assert_eq!(seen.0, "POST");
        assert_eq!(seen.1, "/echo?x=1");
        assert_eq!(seen.2, payload.as_bytes());

        upstream_task.await.unwrap();
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[derive(Clone, Debug)]
    struct FcgiSeen {
        method: String,
        script_name: String,
        script_filename: String,
        path_info: String,
        query: String,
        request_uri: String,
        content_type: String,
        body: Vec<u8>,
    }

    fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(8 + content.len());
        out.push(1);
        out.push(kind);
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&(content.len() as u16).to_be_bytes());
        out.push(0);
        out.push(0);
        out.extend_from_slice(content);
        out
    }

    async fn read_fcgi_record(socket: &mut tokio::net::TcpStream) -> Option<(u8, Vec<u8>)> {
        use tokio::io::AsyncReadExt;
        let mut head = [0u8; 8];
        socket.read_exact(&mut head).await.ok()?;
        let kind = head[1];
        let len = usize::from(u16::from_be_bytes([head[4], head[5]]));
        let pad = usize::from(head[6]);
        let mut content = vec![0u8; len];
        socket.read_exact(&mut content).await.ok()?;
        if pad > 0 {
            let mut padding = vec![0u8; pad];
            socket.read_exact(&mut padding).await.ok()?;
        }
        Some((kind, content))
    }

    fn fcgi_nv_length(raw: &[u8], at: &mut usize) -> Option<usize> {
        let first = *raw.get(*at)?;
        if first < 0x80 {
            *at += 1;
            return Some(usize::from(first));
        }
        let bytes = raw.get(*at..*at + 4)?;
        let len = u32::from_be_bytes([bytes[0] & 0x7f, bytes[1], bytes[2], bytes[3]]) as usize;
        *at += 4;
        Some(len)
    }

    fn fcgi_params(raw: &[u8]) -> BTreeMap<String, String> {
        let mut out = BTreeMap::new();
        let mut at = 0;
        while at < raw.len() {
            let Some(name_len) = fcgi_nv_length(raw, &mut at) else {
                break;
            };
            let Some(value_len) = fcgi_nv_length(raw, &mut at) else {
                break;
            };
            let Some(name) = raw.get(at..at + name_len) else {
                break;
            };
            at += name_len;
            let Some(value) = raw.get(at..at + value_len) else {
                break;
            };
            at += value_len;
            out.insert(
                String::from_utf8_lossy(name).into_owned(),
                String::from_utf8_lossy(value).into_owned(),
            );
        }
        out
    }

    /// Минимальный FastCGI-responder для ROUTE-03: собирает PARAMS/STDIN и
    /// отвечает маркером, по которому видны method/script/query/path_info/body.
    async fn start_fcgi_mock() -> (
        SocketAddr,
        Arc<std::sync::Mutex<Vec<FcgiSeen>>>,
        tokio::task::JoinHandle<()>,
    ) {
        use tokio::io::AsyncWriteExt;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let seen: Arc<std::sync::Mutex<Vec<FcgiSeen>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let collector = Arc::clone(&seen);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let collector = Arc::clone(&collector);
                tokio::spawn(async move {
                    let mut params_raw = Vec::new();
                    let mut body = Vec::new();
                    loop {
                        let Some((kind, content)) = read_fcgi_record(&mut socket).await else {
                            return;
                        };
                        match kind {
                            4 => params_raw.extend_from_slice(&content),
                            5 => {
                                if content.is_empty() {
                                    break;
                                }
                                body.extend_from_slice(&content);
                            }
                            _ => {}
                        }
                    }
                    let params = fcgi_params(&params_raw);
                    let get = |name: &str| params.get(name).cloned().unwrap_or_default();
                    let item = FcgiSeen {
                        method: get("REQUEST_METHOD"),
                        script_name: get("SCRIPT_NAME"),
                        script_filename: get("SCRIPT_FILENAME"),
                        path_info: get("PATH_INFO"),
                        query: get("QUERY_STRING"),
                        request_uri: get("REQUEST_URI"),
                        content_type: get("CONTENT_TYPE"),
                        body: body.clone(),
                    };
                    let text = format!(
                        "Status: 200 OK\r\nContent-Type: text/plain\r\nX-Fcgi-Mock: yes\r\n\r\nFCGI_OK script={} query={} method={} path={} uri={} body={}\n",
                        item.script_name,
                        item.query,
                        item.method,
                        item.path_info,
                        item.request_uri,
                        String::from_utf8_lossy(&body)
                    );
                    collector.lock().unwrap().push(item);
                    let mut response = fcgi_record(6, text.as_bytes());
                    response.extend_from_slice(&fcgi_record(6, &[]));
                    response.extend_from_slice(&fcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
                    let _ = socket.write_all(&response).await;
                    let _ = socket.shutdown().await;
                });
            }
        });
        (addr, seen, task)
    }

    fn last_fcgi_seen(seen: &Arc<std::sync::Mutex<Vec<FcgiSeen>>>) -> FcgiSeen {
        seen.lock()
            .unwrap()
            .last()
            .cloned()
            .expect("FastCGI mock не получил запрос")
    }

    #[tokio::test]
    async fn route03_index_internal_redirect_executes_php_and_never_leaks_source() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.php"), b"<?php SECRET_SOURCE ?>\n").unwrap();
        std::fs::write(root.join("sub").join("index.php"), b"<?php SUB_SECRET ?>\n").unwrap();
        std::fs::write(root.join("index.html"), b"STATIC_HOME").unwrap();
        std::fs::write(root.join("plain.txt"), b"STATIC_OK").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.php index.html;
                        location / {{ try_files $uri $uri/ =404; }}
                        location ~ \.php$ {{ fastcgi_pass {backend}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // GET /: try_files находит каталог, index-module внутренне
        // перенаправляет на /index.php, и его уже исполняет FastCGI-location.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/index.php"), "{text}");
        assert!(!text.contains("SECRET_SOURCE"), "{text}");
        assert!(!text.contains("<?php"), "{text}");
        let first = last_fcgi_seen(&seen);
        assert_eq!(first.method, "GET");
        assert_eq!(first.script_name, "/index.php");
        assert_eq!(first.script_filename, format!("{root_text}/index.php"));
        assert_eq!(first.request_uri, "/");
        assert_eq!(first.query, "");

        // Вложенный каталог: index.php выбирается внутри /sub/ и исполняется.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/sub/", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/sub/index.php"), "{text}");
        assert!(!text.contains("SUB_SECRET"), "{text}");

        // /sub без слеша: внутренний redirect на /sub/ и тот же index.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/sub", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("FCGI_OK script=/sub/index.php"));

        // Статический файл и статический index.html не идут в FastCGI.
        let calls = seen.lock().unwrap().len();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/plain.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"STATIC_OK");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/index.html", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"STATIC_HOME");
        assert_eq!(seen.lock().unwrap().len(), calls);

        // Отсутствующий файл/каталог — 404, без исходника PHP.
        for target in ["/missing", "/missing/"] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{target}");
            assert!(
                !String::from_utf8_lossy(&body).contains("<?php"),
                "{target}"
            );
        }

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_try_files_front_controller_preserves_post_body_and_query_semantics() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.php"), b"<?php FRONT_SECRET ?>\n").unwrap();
        std::fs::write(root.join("plain.txt"), b"STATIC_OK").unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"OUTSIDE_SECRET").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.php;
                        location / {{ try_files $uri $uri/ /index.php?$args; }}
                        location /noq/ {{ try_files $uri /index.php; }}
                        location ~ \.php$ {{ fastcgi_pass {backend}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // Front controller с ?$args: исходная строка запроса доходит до PHP.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/foo/bar?x=1&y=two", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query=x=1&y=two"),
            "{text}"
        );
        assert!(!text.contains("FRONT_SECRET"), "{text}");
        let seen_get = last_fcgi_seen(&seen);
        assert_eq!(seen_get.request_uri, "/foo/bar?x=1&y=two");
        assert_eq!(seen_get.script_name, "/index.php");
        assert_eq!(seen_get.method, "GET");

        // POST к несуществующему статическому пути: method и тело сохраняются.
        let payload = "a=hello&b=2";
        let request = format!(
            "POST /foo/bar?x=1 HTTP/1.1\r\nHost: t\r\nContent-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        let (status, _, body) = h1_parsed(addr, &request).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query=x=1 method=POST"),
            "{text}"
        );
        assert!(text.contains("body=a=hello&b=2"), "{text}");
        let seen_post = last_fcgi_seen(&seen);
        assert_eq!(seen_post.method, "POST");
        assert_eq!(seen_post.body, b"a=hello&b=2");
        assert_eq!(seen_post.content_type, "application/x-www-form-urlencoded");

        // Существующий статический файл обрабатывается статикой, не PHP.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/plain.txt?z=9", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"STATIC_OK");

        // try_files /index.php без `?` очищает args (ngx_http_split_args),
        // как nginx; REQUEST_URI при этом остаётся исходным.
        let before = seen.lock().unwrap().len();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/noq/missing?x=1", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query= method=GET"),
            "{text}"
        );
        assert_eq!(seen.lock().unwrap().len(), before + 1);
        assert_eq!(last_fcgi_seen(&seen).request_uri, "/noq/missing?x=1");

        // Traversal (сырой и percent-encoded) не должен выйти из root.
        for target in [
            "/../secret.txt",
            "/%2e%2e/secret.txt",
            "/%2E%2E%5Csecret.txt",
        ] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert!(
                matches!(status, StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND),
                "{target}: {status}"
            );
            assert!(
                !String::from_utf8_lossy(&body).contains("OUTSIDE_SECRET"),
                "{target}"
            );
        }

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_try_files_status_app_candidate_and_cycle_limit() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("app.php"), b"<?php APP_SOURCE ?>\n").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.html;
                        location = /deny {{ try_files /nope =418; }}
                        location = /a {{ try_files /nope /b; }}
                        location = /b {{ try_files /nope /a; }}
                        location = /app.php {{
                            try_files $uri =404;
                            fastcgi_pass {backend};
                        }}
                        location = /front {{
                            try_files /app.php =404;
                            fastcgi_pass {backend};
                        }}
                        location ~ \.php$ {{
                            try_files $uri =404;
                            fastcgi_pass {backend};
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // try_files =418 завершает запрос без статики/приложения.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/deny", "")).await;
        assert_eq!(status, StatusCode::IM_A_TEAPOT);
        assert_eq!(seen.lock().unwrap().len(), 0, "{body:?}");

        // Найденный файл в app-location идёт в fastcgi_pass, а не в статику.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/app.php", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/app.php"), "{text}");
        assert!(!text.contains("APP_SOURCE"), "{text}");

        // Последний аргумент — URI (не candidat-файл): внутренний redirect в
        // том же location, r->uri = /app.php, SCRIPT_NAME приложения — /app.php.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/front", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/app.php"), "{text}");
        assert!(!text.contains("APP_SOURCE"), "{text}");

        // try_files $uri =404 в PHP location: несуществующий .php — 404 от
        // nginx, в FastCGI не уходит.
        let calls = seen.lock().unwrap().len();
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/nope.php", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{body:?}");
        assert_eq!(seen.lock().unwrap().len(), calls);

        // Взаимный fallback /a → /b → /a ограничен общим ROUTE-02 лимитом.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/a", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_internal_marker_limit_except_and_static_directory_indexes() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::create_dir_all(root.join("empty")).unwrap();
        std::fs::create_dir_all(root.join("list")).unwrap();
        std::fs::write(root.join("dir").join("index.html"), b"DIR_INDEX").unwrap();
        std::fs::write(root.join("list").join("a.txt"), b"A").unwrap();
        std::fs::write(root.join("locked.html"), b"LOCKED").unwrap();
        std::fs::write(root.join("private.php"), b"<?php PRIVATE_SOURCE ?>\n").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.html;
                        location = /go {{ try_files /nope /locked.html; }}
                        location = /locked.html {{
                            internal;
                            limit_except GET {{ deny all; }}
                        }}
                        location = /gate-php {{ try_files /nope /private.php; }}
                        location = /private.php {{
                            internal;
                            fastcgi_pass {backend};
                        }}
                        location /list/ {{ autoindex on; }}
                        location / {{ try_files $uri $uri/ =404; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // internal-location доступен только после внутреннего redirect.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/go", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"LOCKED");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/locked.html", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_ne!(body, b"LOCKED");

        // limit_except целевого location перепроверяется после redirect:
        // GET разрешён, POST — 403 (метод/тело сохранены).
        let (status, _, _) =
            h1_parsed(addr, &h1_request("POST", "/go", "Content-Length: 0\r\n")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // PHP-location с internal; после try_files redirect попадает внутрь.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/gate-php", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/private.php"), "{text}");
        assert!(!text.contains("PRIVATE_SOURCE"), "{text}");
        let calls = seen.lock().unwrap().len();
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/private.php", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(seen.lock().unwrap().len(), calls);

        // Статический index.html: /dir/ и /dir срабатывают через внутренний
        // redirect, содержимое отдаётся статикой.
        for target in ["/dir/", "/dir"] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::OK, "{target}");
            assert_eq!(body, b"DIR_INDEX", "{target}");
        }

        // Каталог без index: autoindex on — листинг, off — 403.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/list/", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(String::from_utf8_lossy(&body).contains("a.txt"));
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/empty/", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/missing/", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn route03_absolute_index_is_last_resort_and_named_try_files_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("sub")).unwrap();
        std::fs::write(root.join("index.php"), b"<?php ABS_SECRET ?>\n").unwrap();
        let (backend, _, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        index index.html /index.php;
                        location / {{ try_files $uri $uri/ =404; }}
                        location ~ \.php$ {{ fastcgi_pass {backend}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        // /sub/ не содержит index.html → абсолютный /index.php как fallback.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/sub/", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(text.contains("FCGI_OK script=/index.php"), "{text}");
        assert!(!text.contains("ABS_SECRET"), "{text}");
        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();

        // Именованные location в try_files пока не поддерживаются: явный
        // отказ при загрузке конфига (а не тихий поиск файла с именем @name).
        let named = dir.path().join("named.conf");
        std::fs::write(
            &named,
            format!(
                "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:0; root \"{root_text}\"; location / {{ try_files $uri @fallback; }} }} }}"
            ),
        )
        .unwrap();
        let err = crate::config::load(&named).unwrap_err().to_string();
        assert!(err.contains("именованный"), "{err}");
    }

    #[tokio::test]
    async fn route03_alias_try_files_and_static_index_stay_inside_alias() {
        let dir = tempfile::tempdir().unwrap();
        let alias_dir = dir.path().join("aliases");
        std::fs::create_dir_all(&alias_dir).unwrap();
        std::fs::write(alias_dir.join("index.html"), b"ALIAS_HOME").unwrap();
        std::fs::write(alias_dir.join("file.txt"), b"ALIAS_FILE").unwrap();
        std::fs::write(alias_dir.join("other.txt"), b"ALIAS_OTHER").unwrap();
        std::fs::write(dir.path().join("secret.txt"), b"OUTSIDE_SECRET").unwrap();
        let alias_text = slash_text(&alias_dir);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{alias_text}";
                        location /a/ {{
                            alias "{alias_text}";
                            index index.html;
                            try_files $uri $uri/ =404;
                        }}
                        location /b/ {{
                            alias "{alias_text}";
                            try_files /other.txt =404;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/a/file.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ALIAS_FILE");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/a/", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ALIAS_HOME");
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/a/missing", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // Литеральный try_files-кандидат в alias-location остаётся внутри alias.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/b/anything", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ALIAS_OTHER");
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/a/%2e%2e/secret.txt", "")).await;
        assert!(matches!(
            status,
            StatusCode::BAD_REQUEST | StatusCode::NOT_FOUND
        ));
        assert!(!String::from_utf8_lossy(&body).contains("OUTSIDE_SECRET"));

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn route03_try_files_expands_fastcgi_script_name() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("index.php"), b"<?php SNIPPET_SECRET ?>\n").unwrap();
        let (backend, seen, mock) = start_fcgi_mock().await;
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location ~ \.php(/|$) {{
                            fastcgi_split_path_info ^(.+?\.php)(/.*)$;
                            fastcgi_index index.php;
                            try_files $fastcgi_script_name =404;
                            fastcgi_pass {backend};
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/index.php/extra?x=1", "")).await;
        assert_eq!(status, StatusCode::OK);
        let text = String::from_utf8_lossy(&body).into_owned();
        assert!(
            text.contains("FCGI_OK script=/index.php query=x=1"),
            "{text}"
        );
        assert!(!text.contains("SNIPPET_SECRET"), "{text}");
        let got = last_fcgi_seen(&seen);
        assert_eq!(got.script_name, "/index.php");
        assert_eq!(got.request_uri, "/index.php/extra?x=1");

        let calls = seen.lock().unwrap().len();
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/missing.php/extra", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(seen.lock().unwrap().len(), calls);

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    // ---------------------------------------------------------------------
    // HTTP-CORE-01: server_tokens/etag/if_modified_since/redirect-флаги/
    // recursive_error_pages/disable_symlinks/merge_slashes/заголовки/
    // chunked_transfer_encoding.
    // ---------------------------------------------------------------------

    fn h1_host(method: &str, target: &str, host: &str, extra: &str) -> String {
        format!("{method} {target} HTTP/1.1\r\nHost: {host}\r\n{extra}Connection: close\r\n\r\n")
    }

    async fn h2_call_headers(
        addr: SocketAddr,
        method: Method,
        uri: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        let tcp = tokio::net::TcpStream::connect(addr).await.unwrap();
        let (mut client, conn) = h2::client::handshake(tcp).await.unwrap();
        tokio::spawn(conn);
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).unwrap();
        let (response, _send) = client.send_request(request, true).unwrap();
        let response = tokio::time::timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let mut body = response.into_body();
        let mut received = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            received.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        (status, headers, received)
    }

    async fn h3_call_headers(
        config: &Config,
        method: Method,
        uri: &str,
        extra: &[(&str, &str)],
    ) -> (StatusCode, HeaderMap, Vec<u8>) {
        use http_body_util::BodyExt as _;
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let mut builder = Request::builder().method(method).uri(uri);
        for (name, value) in extra {
            builder = builder.header(*name, *value);
        }
        let request = builder.body(()).unwrap();
        let (response, _fields) = answer_h3_inner(
            request,
            Bytes::new(),
            7,
            peer,
            local,
            config,
            &config.sites,
            &live,
        )
        .await;
        let status = response.status();
        let headers = response.headers().clone();
        let body = response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec();
        (status, headers, body)
    }

    fn gunzip_body(compressed: &[u8]) -> Vec<u8> {
        use std::io::Read as _;
        let mut out = Vec::new();
        flate2::read::GzDecoder::new(compressed)
            .read_to_end(&mut out)
            .unwrap();
        out
    }

    #[tokio::test]
    async fn http_core_server_tokens_on_off_build_h1_h2_h3() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ return 200 ok; }}
                        location /off {{ server_tokens off; return 200 ok; }}
                        location /build {{ server_tokens build; return 200 ok; }}
                        location /error {{ server_tokens off; return 404; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let h3_config = config.clone();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let version = env!("CARGO_PKG_VERSION");
        let on = format!("nginr/{version}");

        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some(on.as_str())
        );

        let (_, headers, _) = h1_parsed(addr, &h1_request("GET", "/off", "")).await;
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );

        let (_, headers, _) = h1_parsed(addr, &h1_request("GET", "/build", "")).await;
        let build = headers
            .get(header::SERVER)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert!(build.starts_with(&on), "{build}");
        assert!(
            build.contains("build") || build.contains("commit"),
            "{build}"
        );

        // Заголовок добавляется и к error-ответам (404), и к HEAD.
        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/error", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );
        let (status, headers, body) = h1_parsed(addr, &h1_request("HEAD", "/off", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(body.is_empty());
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );

        // HTTP/2
        let (status, headers, _) = h2_call_headers(addr, Method::GET, "/off", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );
        let (_, headers, _) = h2_call_headers(addr, Method::GET, "/", &[]).await;
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some(on.as_str())
        );

        // HTTP/3
        let (status, headers, _) = h3_call_headers(&h3_config, Method::GET, "/off", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some("nginr")
        );
        let (_, headers, _) = h3_call_headers(&h3_config, Method::GET, "/", &[]).await;
        assert_eq!(
            headers.get(header::SERVER).and_then(|v| v.to_str().ok()),
            Some(on.as_str())
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_etag_if_none_match_static_h1_h2_with_gzip_and_ranges() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let hello = b"hello etag world";
        let gzip_plain = "gzipped body text ".repeat(20);
        let static_plain = b"static gzip payload ".repeat(30);
        std::fs::write(root.join("hello.txt"), hello).unwrap();
        std::fs::write(root.join("gzip.txt"), &gzip_plain).unwrap();
        std::fs::write(root.join("staticonly.txt"), &static_plain).unwrap();
        std::fs::write(root.join("staticonly.txt.gz"), gzip_fixture(&static_plain)).unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    gzip on;
                    gzip_min_length 10;
                    gzip_types text/plain;
                    gzip_vary on;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /noetag/ {{ alias "{root_text}/"; etag off; }}
                        location /static/ {{ alias "{root_text}/"; gzip_static on; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let hello_meta = std::fs::metadata(root.join("hello.txt")).unwrap();
        let hello_mtime = file_mtime(&hello_meta);
        let hello_len = hello_meta.len();
        let hello_etag = static_etag(hello_mtime, hello_len);
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/hello.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, hello);
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );
        let hello_lm = headers
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        assert_eq!(reply::parse_http_date(&hello_lm), Some(hello_mtime));

        // If-None-Match: точное совпадение, weak-форма, список и `*`.
        for value in [
            hello_etag.clone(),
            format!("W/{hello_etag}"),
            format!("\"other\", {hello_etag}"),
            "*".to_string(),
        ] {
            let extra = format!("If-None-Match: {value}\r\n");
            let (status, headers, body) =
                h1_parsed(addr, &h1_request("GET", "/hello.txt", &extra)).await;
            assert_eq!(status, StatusCode::NOT_MODIFIED, "{value}");
            assert!(body.is_empty(), "{value}");
            assert_eq!(
                headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
                Some(hello_etag.as_str()),
                "{value}"
            );
            assert_eq!(
                headers
                    .get(header::LAST_MODIFIED)
                    .and_then(|v| v.to_str().ok()),
                Some(hello_lm.as_str()),
                "{value}"
            );
            assert!(headers.get(header::CONTENT_LENGTH).is_none(), "{value}");
            assert!(headers.get(header::CONTENT_TYPE).is_none(), "{value}");
        }
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request("GET", "/hello.txt", "If-None-Match: \"other\"\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, hello);

        // HEAD и range: условный 304 выигрывает у диапазона.
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "HEAD",
                "/hello.txt",
                &format!("If-None-Match: {hello_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        let (status, headers, body) = h1_parsed(
            addr,
            &h1_request("GET", "/hello.txt", "Range: bytes=0-4\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::PARTIAL_CONTENT);
        assert_eq!(body, b"hello");
        assert_eq!(
            headers
                .get(header::CONTENT_RANGE)
                .and_then(|v| v.to_str().ok()),
            Some("bytes 0-4/16")
        );
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );
        assert!(headers.get(header::LAST_MODIFIED).is_some());
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/hello.txt",
                &format!("Range: bytes=0-4\r\nIf-None-Match: {hello_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        // If-Modified-Since продолжает работать при etag off, а If-None-Match — нет.
        let (status, headers, _) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/noetag/hello.txt",
                &format!("If-None-Match: {hello_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::ETAG).is_none());
        assert!(headers.get(header::LAST_MODIFIED).is_some());
        let (status, headers, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/noetag/hello.txt",
                &format!("If-Modified-Since: {hello_lm}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert!(headers.get(header::ETAG).is_none());
        let (_, headers, body) = h1_parsed(addr, &h1_request("GET", "/noetag/hello.txt", "")).await;
        assert_eq!(body, hello);
        assert!(headers.get(header::ETAG).is_none());

        // Динамический gzip: ETag ослабляется, 304 по weak-форме без тела.
        let gzip_meta = std::fs::metadata(root.join("gzip.txt")).unwrap();
        let gzip_etag = format!("W/{}", static_etag(file_mtime(&gzip_meta), gzip_meta.len()));
        let accept = "Accept-Encoding: gzip\r\n";
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/gzip.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(gzip_etag.as_str())
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none());
        assert_eq!(gunzip_body(&body), gzip_plain.as_bytes());
        let extra = format!("{accept}If-None-Match: {gzip_etag}\r\n");
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/gzip.txt", &extra)).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert!(headers.get(header::CONTENT_ENCODING).is_none());

        // gzip_static: ETag берётся от .gz-файла (mtime/размер .gz).
        let gz_meta = std::fs::metadata(root.join("staticonly.txt.gz")).unwrap();
        let gz_etag = static_etag(file_mtime(&gz_meta), gz_meta.len());
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/static/staticonly.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(gz_etag.as_str())
        );
        assert_eq!(gunzip_body(&body), static_plain.as_slice());
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/static/staticonly.txt",
                &format!("{accept}If-None-Match: {gz_etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        // HTTP/2: те же ETag/304.
        let (status, headers, body) = h2_call_headers(addr, Method::GET, "/hello.txt", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, hello);
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );
        let (status, headers, body) = h2_call_headers(
            addr,
            Method::GET,
            "/hello.txt",
            &[("if-none-match", hello_etag.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());
        assert_eq!(
            headers.get(header::ETAG).and_then(|v| v.to_str().ok()),
            Some(hello_etag.as_str())
        );

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_if_modified_since_modes_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("plain.txt"), b"ims test").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /before/ {{ alias "{root_text}/"; if_modified_since before; }}
                        location /off/ {{ alias "{root_text}/"; if_modified_since off; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, headers, _) = h1_parsed(addr, &h1_request("GET", "/plain.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        let etag = headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        let lm = headers
            .get(header::LAST_MODIFIED)
            .and_then(|v| v.to_str().ok())
            .unwrap()
            .to_string();
        let t = reply::parse_http_date(&lm).unwrap();

        // (путь, режим)
        for (path, mode) in [
            ("/plain.txt", "exact"),
            ("/before/plain.txt", "before"),
            ("/off/plain.txt", "off"),
        ] {
            for ts in [t - 1, t, t + 1] {
                let extra = format!("If-Modified-Since: {}\r\n", reply::http_date(ts));
                let (status, _, body) = h1_parsed(addr, &h1_request("GET", path, &extra)).await;
                let want_304 = match mode {
                    "exact" => ts == t,
                    "before" => ts >= t,
                    _ => false,
                };
                assert_eq!(
                    status == StatusCode::NOT_MODIFIED,
                    want_304,
                    "{mode} ts={ts} t={t}"
                );
                assert_eq!(body.is_empty(), want_304, "{mode} ts={ts}");
            }
            let (status, _, _) = h1_parsed(
                addr,
                &h1_request("GET", path, "If-Modified-Since: not a date\r\n"),
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{mode} invalid IMS");
        }

        // Взаимодействие IMS и If-None-Match как в nginx: изменившийся по IMS
        // ответ отдаётся целиком, даже если ETag совпал.
        let encoded = reply::http_date(t);
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/plain.txt",
                &format!(
                    "If-Modified-Since: {}\r\nIf-None-Match: {etag}\r\n",
                    reply::http_date(t - 1)
                ),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"ims test");
        let (status, _, _) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/plain.txt",
                &format!("If-Modified-Since: {encoded}\r\nIf-None-Match: \"other\"\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, body) = h1_parsed(
            addr,
            &h1_request(
                "GET",
                "/plain.txt",
                &format!("If-Modified-Since: {encoded}\r\nIf-None-Match: {etag}\r\n"),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        assert!(body.is_empty());

        // HTTP/2: before принимает более позднюю дату, exact — нет.
        let later = reply::http_date(t + 1);
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/before/plain.txt",
            &[("if-modified-since", later.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::NOT_MODIFIED);
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/plain.txt",
            &[("if-modified-since", later.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/off/plain.txt",
            &[("if-modified-since", encoded.as_str())],
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[test]
    fn http_core_redirect_flags_default_ports_ipv6_and_port_toggle() {
        let base = || {
            let mut response = Response::new(empty_body());
            response
                .headers_mut()
                .insert(header::LOCATION, header::HeaderValue::from_static("/x?y=1"));
            response
        };
        let request_headers = || {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::HOST,
                header::HeaderValue::from_static("Example.test:9999"),
            );
            headers
        };
        let location = |response: &Response<RespBody>| {
            response
                .headers()
                .get(header::LOCATION)
                .and_then(|v| v.to_str().ok())
                .unwrap()
                .to_string()
        };

        let reply = Reply::default();
        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &request_headers(),
            false,
            "127.0.0.1:80".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://example.test/x?y=1");
        assert_eq!(
            response
                .headers()
                .get(header::SERVER)
                .and_then(|v| v.to_str().ok()),
            Some(format!("nginr/{}", env!("CARGO_PKG_VERSION")).as_str())
        );

        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &request_headers(),
            true,
            "127.0.0.1:443".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "https://example.test/x?y=1");

        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &request_headers(),
            true,
            "127.0.0.1:8443".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "https://example.test:8443/x?y=1");

        let mut no_port = Reply::default();
        no_port.core.port_in_redirect = false;
        let mut response = base();
        finalize_core_response(
            &mut response,
            &no_port,
            &request_headers(),
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://example.test/x?y=1");

        let mut relative = Reply::default();
        relative.core.absolute_redirect = false;
        let mut response = base();
        finalize_core_response(
            &mut response,
            &relative,
            &request_headers(),
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "/x?y=1");

        // IPv6-литерал в Host получает скобки; порт берётся из локального
        // сокета, а не из Host.
        let mut v6 = HeaderMap::new();
        v6.insert(header::HOST, header::HeaderValue::from_static("[::1]:9999"));
        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &v6,
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://[::1]:8080/x?y=1");

        // Без Host — локальный адрес соединения.
        let mut response = base();
        finalize_core_response(
            &mut response,
            &reply,
            &HeaderMap::new(),
            false,
            "127.0.0.1:8080".parse().unwrap(),
            &[],
        );
        assert_eq!(location(&response), "http://127.0.0.1:8080/x?y=1");
    }

    #[tokio::test]
    async fn http_core_redirect_flags_rewrite_proxy_h1_h2_h3() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let mock = tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut buf = [0u8; 1024];
                let _ = socket.read(&mut buf).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 302 Found\r\nLocation: /moved?x=1\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 2s;
                    proxy_send_timeout 2s;
                    server {{
                        listen 127.0.0.1:0 http2;
                        server_name primary.test;
                        root t;
                        location /default {{ return 302 /target?a=1; }}
                        location /rel {{ absolute_redirect off; return 302 /target?a=1; }}
                        location /noport {{ port_in_redirect off; return 302 /target?a=1; }}
                        location /sname {{ server_name_in_redirect on; return 302 /target?a=1; }}
                        location /permanent {{ rewrite ^/permanent$ /target?q=2 permanent; }}
                        location /proxy {{ proxy_pass http://{upstream}; }}
                        location /proxyrel {{ absolute_redirect off; proxy_pass http://{upstream}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let h3_config = config.clone();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let port = addr.port();

        let (status, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/default", "example.test", "")).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://example.test:{port}/target?a=1").as_str())
        );

        // Порт из Host не используется — только порт локального сокета.
        let (_, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/default", "example.test:7777", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://example.test:{port}/target?a=1").as_str())
        );

        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/rel", "example.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/target?a=1")
        );

        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/noport", "example.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("http://example.test/target?a=1")
        );

        // server_name_in_redirect on: первое server_name вместо Host.
        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/sname", "other.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://primary.test:{port}/target?a=1").as_str())
        );

        let (status, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/permanent", "example.test", "")).await;
        assert_eq!(status, StatusCode::MOVED_PERMANENTLY);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://example.test:{port}/target?q=2").as_str())
        );

        // Относительный Location от upstream абсолютизируется тем же фильтром.
        let (status, headers, _) =
            h1_parsed(addr, &h1_host("GET", "/proxy", "front.test", "")).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://front.test:{port}/moved?x=1").as_str())
        );
        let (_, headers, _) = h1_parsed(addr, &h1_host("GET", "/proxyrel", "front.test", "")).await;
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("/moved?x=1")
        );

        // HTTP/2 и HTTP/3 (https-схема).
        let (status, headers, _) =
            h2_call_headers(addr, Method::GET, "/default", &[("host", "h2.test")]).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some(format!("http://h2.test:{port}/target?a=1").as_str())
        );
        let (status, headers, _) =
            h3_call_headers(&h3_config, Method::GET, "/default", &[("host", "h3.test")]).await;
        assert_eq!(status, StatusCode::FOUND);
        assert_eq!(
            headers.get(header::LOCATION).and_then(|v| v.to_str().ok()),
            Some("https://h3.test:8080/target?a=1")
        );

        shutdown.cancel();
        serve.await.unwrap();
        mock.abort();
    }

    #[tokio::test]
    async fn http_core_disable_symlinks_on_from_and_default_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        let outside = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.join("dir")).unwrap();
        std::fs::write(root.join("real.txt"), b"REAL").unwrap();
        std::fs::write(root.join("dir").join("child.txt"), b"CHILD").unwrap();
        let secret = outside.path().join("secret.txt");
        std::fs::write(&secret, b"SECRET").unwrap();
        let inside = root.join("inside.txt");
        let leak = root.join("leak.txt");
        let from = root.join("from");
        let linked = {
            #[cfg(unix)]
            {
                std::os::unix::fs::symlink(root.join("real.txt"), inside.as_path()).is_ok()
                    && std::os::unix::fs::symlink(secret.as_path(), leak.as_path()).is_ok()
                    && std::os::unix::fs::symlink(root.join("dir"), from.as_path()).is_ok()
            }
            #[cfg(windows)]
            {
                std::os::windows::fs::symlink_file(root.join("real.txt"), &inside).is_ok()
                    && std::os::windows::fs::symlink_file(&secret, &leak).is_ok()
                    && std::os::windows::fs::symlink_dir(root.join("dir"), &from).is_ok()
            }
        };
        if !linked {
            // Windows без права symlink (или ОС без поддержки) — тест пропущен.
            return;
        }
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /on/ {{ alias "{root_text}/"; disable_symlinks on; }}
                        location /onfrom/ {{
                            alias "{root_text}/";
                            # nginx treats a quote inside an unquoted token as
                            # a literal character, so from= must be unquoted.
                            disable_symlinks on from={root_text}/from;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // disable_symlinks off (default): ссылка внутри корня и наружу работает.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/inside.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/leak.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"SECRET");

        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/real.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/inside.txt", "")).await;
        assert_eq!(
            status,
            StatusCode::FORBIDDEN,
            "symlink внутри корня запрещён"
        );
        assert_ne!(body, b"REAL");
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/on/leak.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(6).any(|w| w == b"SECRET"));
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/on/from/child.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // from= исключает компоненты до указанного префикса из проверки.
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/onfrom/from/child.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"CHILD");
        // Ссылка вне from-префикса по-прежнему запрещена.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/onfrom/inside.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        // HTTP/2: то же решение (403).
        let (status, _, _) = h2_call_headers(addr, Method::GET, "/on/inside.txt", &[]).await;
        assert_eq!(status, StatusCode::FORBIDDEN);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn http_core_disable_symlinks_if_not_owner_unix() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("real.txt"), b"REAL").unwrap();
        let link = root.join("same.txt");
        if std::os::unix::fs::symlink(root.join("real.txt"), link.as_path()).is_err() {
            return;
        }
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /owner/ {{ alias "{root_text}/"; disable_symlinks if_not_owner; }}
                        location /on/ {{ alias "{root_text}/"; disable_symlinks on; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        // Владелец ссылки и цели совпадает — if_not_owner пропускает.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/owner/same.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"REAL");
        // on запрещает любую ссылку.
        let (status, _, _) = h1_parsed(addr, &h1_request("GET", "/on/same.txt", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_merge_slashes_on_off_uri_locations_and_raw_request_uri_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("files")).unwrap();
        std::fs::write(root.join("files").join("a.txt"), b"FILE").unwrap();
        let root_text = slash_text(&root);

        for (merge_off, cases) in [
            (
                false,
                vec![
                    (
                        "//foo///bar?q=//x",
                        StatusCode::OK,
                        "exact|/foo/bar|//foo///bar?q=//x|q=//x",
                    ),
                    (
                        "/%2Ffoo///bar?q=//x",
                        StatusCode::OK,
                        "exact|/foo/bar|/%2Ffoo///bar?q=//x|q=//x",
                    ),
                    ("/re///x", StatusCode::OK, "regex|/re/x|/re///x"),
                    (
                        "/foo//bar?q=1",
                        StatusCode::OK,
                        "exact|/foo/bar|/foo//bar?q=1|q=1",
                    ),
                ],
            ),
            (
                true,
                vec![
                    (
                        "//foo///bar?q=//x",
                        StatusCode::OK,
                        "root|//foo///bar|//foo///bar?q=//x",
                    ),
                    (
                        "/%2Ffoo///bar?q=//x",
                        StatusCode::OK,
                        "root|//foo///bar|/%2Ffoo///bar?q=//x",
                    ),
                    ("/re///x", StatusCode::OK, "root|/re///x|/re///x"),
                    (
                        "/foo//bar?q=1",
                        StatusCode::OK,
                        "root|/foo//bar|/foo//bar?q=1",
                    ),
                ],
            ),
        ] {
            let merge_line = if merge_off { "merge_slashes off;" } else { "" };
            let conf = dir.path().join(if merge_off {
                "nginx-off.conf"
            } else {
                "nginx-on.conf"
            });
            std::fs::write(
                &conf,
                format!(
                    r#"
                    events {{ worker_connections 64; }}
                    http {{
                        {merge_line}
                        server {{
                            listen 127.0.0.1:0 http2;
                            root "{root_text}";
                            location = /foo/bar {{ return 200 "exact|$uri|$request_uri|$args"; }}
                            location ~ ^/re/x$ {{ return 200 "regex|$uri|$request_uri"; }}
                            location /files/ {{ }}
                            location / {{ return 200 "root|$uri|$request_uri"; }}
                        }}
                    }}
                    "#
                ),
            )
            .unwrap();
            let config = crate::config::load(&conf).unwrap();
            let (addr, shutdown, serve) = bind_conf_server(config).await;
            for (target, want_status, want_body) in cases {
                let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
                assert_eq!(status, want_status, "{target} merge_off={merge_off}");
                assert_eq!(
                    String::from_utf8_lossy(&body),
                    want_body,
                    "{target} merge_off={merge_off}"
                );
            }
            // Статика по схлопнутому URI находится в обоих режимах (пустые
            // компоненты пути не создают файловых сегментов).
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/files//a.txt", "")).await;
            assert_eq!(status, StatusCode::OK, "merge_off={merge_off}");
            assert_eq!(body, b"FILE");
            // Dot-segments нормализуются до выбора location; выход из корня
            // через `..` запрещён.
            for target in ["/files/../a.txt", "/files//../a.txt", "/files/%2e%2e/a.txt"] {
                let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
                assert_eq!(status, StatusCode::OK, "{target} merge_off={merge_off}");
                assert_eq!(
                    String::from_utf8_lossy(&body),
                    format!("root|/a.txt|{target}").as_str(),
                    "{target} merge_off={merge_off}"
                );
            }
            for target in [
                "/../a.txt",
                "/files/../../a.txt",
                "/%2e%2e/a.txt",
                "/files/%2e%2e/%2e%2e/a.txt",
            ] {
                let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
                assert_eq!(
                    status,
                    StatusCode::BAD_REQUEST,
                    "{target} merge_off={merge_off}"
                );
            }
            // HTTP/2: тот же URI и тот же результат.
            let (status, _, body) = h2_call_headers(addr, Method::GET, "/re///x", &[]).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                String::from_utf8_lossy(&body),
                if merge_off {
                    "root|/re///x|/re///x"
                } else {
                    "regex|/re/x|/re///x"
                },
                "merge_off={merge_off}"
            );
            shutdown.cancel();
            serve.await.unwrap();
        }
    }

    #[tokio::test]
    async fn percent_encoded_dot_segments_cannot_bypass_location_or_access() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("public"), b"public-body").unwrap();
        std::fs::write(root.join("admin"), b"admin-body").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location /public {{ return 200 "public"; }}
                        location /admin {{ deny all; }}
                        location /open {{ return 200 "$uri|$args|$request_uri"; }}
                        location / {{ return 200 "root"; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        for target in [
            "/public/../admin",
            "/public/%2e%2e/admin",
            "/public/%2E%2E/admin",
            "/public/%2e%2e%2fadmin",
        ] {
            let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{target}");
            assert_ne!(body, b"public", "{target}");
        }

        let target = "/public/%2e%2e/open?q=1&x=%2e%2e";
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", target, "")).await;
        assert_eq!(status, StatusCode::OK, "{target}");
        assert_eq!(
            String::from_utf8_lossy(&body),
            format!("/open|q=1&x=%2e%2e|{target}").as_str()
        );

        for target in ["/../admin", "/public/../../admin", "/%2e%2e/admin"] {
            let (status, _, _) = h1_parsed(addr, &h1_request("GET", target, "")).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{target}");
        }

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_underscores_and_invalid_headers_h1_h2() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            r#"
            events { worker_connections 64; }
            http {
                server {
                    listen 127.0.0.1:0 http2;
                    server_name default.test;
                    root t;
                    location / { return 200 "default|$http_x_private"; }
                }
                server {
                    listen 127.0.0.1:0 http2;
                    server_name allow.test;
                    root t;
                    underscores_in_headers on;
                    location / { return 200 "allow|$http_x_private"; }
                }
                server {
                    listen 127.0.0.1:0 http2;
                    server_name strict.test;
                    root t;
                    ignore_invalid_headers off;
                    location / { return 200 "strict|$http_x_private"; }
                }
                server {
                    listen 127.0.0.1:0 http2;
                    server_name strictallow.test;
                    root t;
                    underscores_in_headers on;
                    ignore_invalid_headers off;
                    location / { return 200 "strictallow|$http_x_private"; }
                }
            }
            "#,
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // По умолчанию underscore-заголовок отбрасывается (ignore on).
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "default.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"default|");

        // underscores_in_headers on — заголовок виден как $http_x_private.
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "allow.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allow|secret");

        // ignore_invalid_headers off + underscores off → 400 на underscore.
        let (status, _, _) = h1_parsed(
            addr,
            &h1_host("GET", "/", "strict.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, body) = h1_parsed(addr, &h1_host("GET", "/", "strict.test", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"strict|");

        // underscore разрешён, но другой невалидный символ имени (`.`) — нет.
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "strictallow.test", "X_Private: secret\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"strictallow|secret");
        let (status, _, _) = h1_parsed(
            addr,
            &h1_host("GET", "/", "strictallow.test", "X.Bad: nope\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let (status, _, body) = h1_parsed(
            addr,
            &h1_host("GET", "/", "default.test", "X.Bad: nope\r\n"),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"default|");

        // HTTP/2: та же политика.
        let (status, _, body) = h2_call_headers(
            addr,
            Method::GET,
            "/",
            &[("host", "allow.test"), ("x_private", "secret")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"allow|secret");
        let (status, _, body) = h2_call_headers(
            addr,
            Method::GET,
            "/",
            &[("host", "default.test"), ("x_private", "secret")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"default|");
        let (status, _, _) = h2_call_headers(
            addr,
            Method::GET,
            "/",
            &[("host", "strict.test"), ("x_private", "secret")],
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_chunked_transfer_encoding_off_buffers_with_content_length() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(&root).unwrap();
        let plain = "chunked transfer body ".repeat(200);
        std::fs::write(root.join("big.txt"), &plain).unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    gzip on;
                    gzip_min_length 16;
                    gzip_types text/plain;
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        location / {{ }}
                        location /off/ {{ alias "{root_text}/"; chunked_transfer_encoding off; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let accept = "Accept-Encoding: gzip\r\n";
        // on (default): гипер использует chunked для неизвестной длины gzip-тела.
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/big.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(
            headers
                .get(header::TRANSFER_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("chunked")
        );
        assert!(headers.get(header::CONTENT_LENGTH).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(gunzip_body(&body), plain.as_bytes());

        // off: нет Transfer-Encoding, тело буферизовано и получает Content-Length.
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("GET", "/off/big.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(body.len().to_string().as_str())
        );
        assert_eq!(gunzip_body(&body), plain.as_bytes());

        // Без gzip (Content-Length известен) поведение не меняется.
        let (status, headers, body) = h1_parsed(addr, &h1_request("GET", "/off/big.txt", "")).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok()),
            Some(plain.len().to_string().as_str())
        );
        assert_eq!(body, plain.as_bytes());

        // HEAD при off: без chunked и без тела.
        let (status, headers, body) =
            h1_parsed(addr, &h1_request("HEAD", "/off/big.txt", accept)).await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert!(body.is_empty());

        // HTTP/2 не использует chunked в любом случае; off не ломает gzip.
        let (status, headers, body) = h2_call_headers(
            addr,
            Method::GET,
            "/off/big.txt",
            &[("accept-encoding", "gzip")],
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert!(headers.get(header::TRANSFER_ENCODING).is_none());
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|v| v.to_str().ok()),
            Some("gzip")
        );
        assert_eq!(gunzip_body(&body), plain.as_bytes());
        let (status, _, body) = h2_call_headers(addr, Method::GET, "/off/big.txt", &[]).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, plain.as_bytes());

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[tokio::test]
    async fn http_core_recursive_error_pages_bounded_chains() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("www");
        std::fs::create_dir_all(root.join("chain").join("emptydir")).unwrap();
        std::fs::create_dir_all(root.join("chain-off").join("emptydir")).unwrap();
        std::fs::write(root.join("e404.html"), b"E404").unwrap();
        std::fs::write(root.join("e500.html"), b"E500").unwrap();
        let root_text = slash_text(&root);
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0 http2;
                        root "{root_text}";
                        error_page 404 /e404.html;
                        location /plain {{ }}
                        location /rec {{
                            recursive_error_pages on;
                            error_page 404 /missing.html;
                            error_page 500 /e500.html;
                        }}
                        location /rec-off {{
                            error_page 404 /missing.html;
                            error_page 500 /e500.html;
                        }}
                        location /chain {{
                            recursive_error_pages on;
                            error_page 403 /missing403.html;
                            error_page 404 /e404.html;
                            error_page 500 /e500.html;
                        }}
                        location /chain-off {{
                            error_page 403 /missing403.html;
                            error_page 404 /e404.html;
                            error_page 500 /e500.html;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        // Существующий файл error_page: прежнее поведение (404 + тело файла).
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/plain/nothere.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"E404");

        // Без recursive_error_pages: ошибка цели error_page не рекурсирует.
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/rec-off/nothere.txt", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert!(!body.windows(4).any(|w| w == b"E500"));
        let (status, _, body) =
            h1_parsed(addr, &h1_request("GET", "/chain-off/emptydir/", "")).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        assert!(!body.windows(4).any(|w| w == b"E404"));

        // recursive on: 404 → отсутствующая страница (again 404) ... → после
        // исчерпания переходов — error_page 500.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/rec/nothere.txt", "")).await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(body, b"E500");

        // recursive on: 403 → отсутствующая 403-страница → 404 → error_page 404.
        let (status, _, body) = h1_parsed(addr, &h1_request("GET", "/chain/emptydir/", "")).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"E404");

        // Тот же рекурсивный переход по HTTP/2.
        let (status, body) = h2_call(addr, Method::GET, "/chain/emptydir/").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, b"E404");

        shutdown.cancel();
        serve.await.unwrap();
    }

    /// BODY-01: chunked-тело без Content-Length проверяется по фактически
    /// прочитанным байтам на путях, которые тело не используют: статика,
    /// `return` и ответ об ошибке (404). Content-Length проверяется по
    /// заголовку до чтения (граница ровно `client_max_body_size` разрешена).
    #[tokio::test]
    async fn chunked_body_limit_is_enforced_on_static_return_and_error_paths() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(root.join("static")).unwrap();
        std::fs::write(root.join("static").join("plain.txt"), b"ok").unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 4;
                    server {{
                        listen 127.0.0.1:0;
                        root "{}";
                        location /static/ {{ }}
                        location /ret {{ return 200 "ok"; }}
                    }}
                }}
                "#,
                slash_text(&root)
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        for path in ["/static/plain.txt", "/ret", "/missing.txt"] {
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nabcde\r\n0\r\n\r\n"
            );
            let (status, _, body) = h1_parsed(addr, &request).await;
            assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{path}: {body:?}");
        }

        // Ровно лимит (4 байта) проходит, 5 — 413 ещё по Content-Length до чтения.
        let exact = "GET /static/plain.txt HTTP/1.1\r\nHost: t\r\nContent-Length: 4\r\nConnection: close\r\n\r\nabcd";
        let (status, _, body) = h1_parsed(addr, exact).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body, b"ok");

        let over = "GET /ret HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\n";
        let (status, _, body) = h1_parsed(addr, over).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE, "{body:?}");

        let chunked_exact = "GET /static/plain.txt HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n4\r\nabcd\r\n0\r\n\r\n";
        let (status, _, body) = h1_parsed(addr, chunked_exact).await;
        assert_eq!(status, StatusCode::OK, "{body:?}");
        assert_eq!(body, b"ok");

        shutdown.cancel();
        serve.await.unwrap();
    }

    /// `client_max_body_size 0` отключает проверку: большой chunked-поток
    /// на пути `return` дочитывается и не даёт 413.
    #[tokio::test]
    async fn client_max_body_size_zero_disables_chunked_limit() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            r#"
            events { worker_connections 64; }
            http {
                client_max_body_size 0;
                server {
                    listen 127.0.0.1:0;
                    root t;
                    location /ret { return 200 "ok"; }
                }
            }
            "#,
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert_eq!(config.max_body_bytes, u64::MAX);
        let (addr, shutdown, serve) = bind_conf_server(config).await;
        let body = "z".repeat(32 * 1024);
        let request = format!(
            "GET /ret HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{}\r\n0\r\n\r\n",
            body.len(),
            body
        );
        let (status, _, response_body) = h1_parsed(addr, &request).await;
        assert_eq!(status, StatusCode::OK, "{response_body:?}");
        assert_eq!(response_body, b"ok");
        shutdown.cancel();
        serve.await.unwrap();
    }

    /// `client_max_body_size 0` отключает только лимит входного тела: фильтры
    /// ответа (sub_filter/body edit и gunzip) остаются ограничены безопасным
    /// `max_response_body_bytes` (1 MiB по умолчанию для этого случая).
    #[tokio::test]
    async fn client_max_body_size_zero_keeps_response_filter_cap() {
        const CAP: u64 = 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let mut page = vec![b'a'; usize::try_from(CAP + 1).unwrap()];
        page[..3].copy_from_slice(b"foo");
        std::fs::write(root.join("big.html"), &page).unwrap();

        let plain = vec![b'a'; usize::try_from(CAP + 1).unwrap()];
        let compressed = gzip_fixture(&plain);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let payload = compressed.clone();
        let upstream_task = tokio::spawn(async move {
            let Ok((mut socket, _)) = listener.accept().await else {
                return;
            };
            let mut head = Vec::new();
            let mut tmp = [0u8; 4096];
            loop {
                let Ok(n) = socket.read(&mut tmp).await else {
                    return;
                };
                if n == 0 {
                    return;
                }
                head.extend_from_slice(&tmp[..n]);
                if head.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
            }
            let mut wire = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            )
            .into_bytes();
            wire.extend_from_slice(&payload);
            let _ = socket.write_all(&wire).await;
        });

        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 0;
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 5s;
                    proxy_send_timeout 2s;
                    server {{
                        listen 127.0.0.1:0;
                        root "{}";
                        location / {{
                            sub_filter foo BAR;
                            sub_filter_once on;
                        }}
                        location /gzip {{
                            gunzip on;
                            proxy_pass http://{upstream};
                        }}
                    }}
                }}
                "#,
                slash_text(&root)
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        assert_eq!(config.max_body_bytes, u64::MAX);
        assert_eq!(config.max_response_body_bytes, CAP);
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) = h1_parsed(
            addr,
            "GET /big.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK, "body_len={}", body.len());
        assert_eq!(
            body.len(),
            page.len(),
            "oversized ответ не должен буферизоваться"
        );
        assert!(
            body.starts_with(b"foo"),
            "sub_filter не должен применяться к ответу сверх безопасного cap"
        );

        let (status, _, body) = h1_parsed(
            addr,
            "GET /gzip HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(
            status,
            StatusCode::INTERNAL_SERVER_ERROR,
            "gunzip сверх cap должен отклоняться"
        );
        assert!(
            body.len() < 1024,
            "gunzip-бомба не должна разжиматься без ограничения: {} байт",
            body.len()
        );

        shutdown.cancel();
        serve.await.unwrap();
        upstream_task.await.unwrap();
    }

    #[test]
    fn absorb_h3_body_joins_chunks_and_rejects_limits_and_short_reads() {
        let chunks = [Ok(Some(&b"ab"[..])), Ok(Some(&b"c"[..])), Ok(None)];
        assert_eq!(absorb_h3_body(&chunks, None, 10).unwrap(), b"abc".to_vec());
        assert_eq!(
            absorb_h3_body(&[Ok(Some(&b"abcde"[..]))], None, 4),
            Err(H3BodyFail::Limit)
        );
        assert_eq!(
            absorb_h3_body(&[Ok(Some(&b"abcd"[..]))], Some(9), 4),
            Err(H3BodyFail::Limit)
        );
        assert_eq!(
            absorb_h3_body(&[Err(())], None, 10),
            Err(H3BodyFail::Closed)
        );
        assert_eq!(
            absorb_h3_body(&[Ok(Some(&b"a"[..])), Ok(None)], Some(2), 10),
            Err(H3BodyFail::Closed)
        );
        assert_eq!(
            absorb_h3_body(&[Ok(None)], None, 10).unwrap(),
            Vec::<u8>::new()
        );
    }

    #[tokio::test]
    async fn read_h3_request_body_times_out_when_recv_never_completes() {
        let result =
            read_h3_request_body(std::future::pending, None, 10, Duration::from_millis(20)).await;
        assert_eq!(result, Err(H3BodyFail::Timeout));
    }

    #[tokio::test]
    async fn http3_body_is_collected_after_access_and_limit_fails_closed() {
        use std::sync::atomic::AtomicBool;

        let hits = Arc::new(AtomicU32::new(0));
        let (auth, auth_task) = auth_set_backend(Arc::clone(&hits)).await;
        let upstream = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&accepted);
        let upstream_task = tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_millis(200), upstream.accept())
                .await
                .is_ok()
            {
                flag.store(true, Ordering::Relaxed);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("root");
        std::fs::create_dir_all(&root).unwrap();
        let root_text = root.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 4;
                    proxy_connect_timeout 1s;
                    proxy_read_timeout 1s;
                    proxy_send_timeout 1s;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root_text}";
                        location / {{
                            auth_request /auth;
                            proxy_pass http://127.0.0.1:{upstream_port};
                        }}
                        location = /auth {{
                            internal;
                            proxy_pass http://{auth};
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        let recv: H3Recv = Arc::new(move || -> H3RecvFuture {
            Box::pin(async { Ok::<_, ()>(Some(Bytes::from_static(b"abcde"))) })
        });
        let request = Request::builder()
            .method(Method::POST)
            .uri("/")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            request,
            H3Body::stream(recv, None),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        assert_eq!(
            hits.load(Ordering::Relaxed),
            1,
            "access-фаза должна выполниться до чтения тела"
        );
        upstream_task.await.unwrap();
        assert!(
            !accepted.load(Ordering::Relaxed),
            "апстрим не должен открываться при превышении лимита"
        );
        auth_task.abort();
    }

    #[tokio::test]
    async fn http3_buffered_proxy_forwards_body() {
        use http_body_util::BodyExt as _;
        use std::sync::atomic::AtomicBool;

        async fn read_upstream(sock: &mut tokio::net::TcpStream) -> (String, String, Vec<u8>) {
            let mut buf = Vec::new();
            let mut tmp = [0u8; 1024];
            let header_end = loop {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|window| window == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&buf[..header_end - 4]).to_string();
            let mut content_length = 0usize;
            for line in head.split("\r\n").skip(1) {
                let lower = line.to_ascii_lowercase();
                if let Some(value) = lower.strip_prefix("content-length:") {
                    content_length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = buf[header_end..].to_vec();
            while body.len() < content_length {
                let n = sock.read(&mut tmp).await.unwrap();
                assert!(n > 0);
                body.extend_from_slice(&tmp[..n]);
            }
            body.truncate(content_length);
            let request_line = head.split("\r\n").next().unwrap_or("");
            let mut parts = request_line.split_whitespace();
            let method = parts.next().unwrap_or("").to_string();
            let path = parts.next().unwrap_or("").to_string();
            (method, path, body)
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            for _ in 0..2 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let item = read_upstream(&mut sock).await;
                recorded.lock().unwrap().push(item);
                sock.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                )
                .await
                .unwrap();
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ proxy_pass http://127.0.0.1:{port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();

        let post = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_LENGTH, "2")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            post,
            Bytes::from_static(b"hi"),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let post_body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(post_body.as_ref(), b"ok");

        let get = Request::builder()
            .method(Method::GET)
            .uri("/")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            get,
            Bytes::new(),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let got = seen.lock().unwrap().clone();
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].0, "POST");
        assert_eq!(got[0].1, "/");
        assert_eq!(got[0].2, b"hi");
        assert_eq!(got[1].0, "GET");
        assert_eq!(got[1].2, b"");

        let limited = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let limited_port = limited.local_addr().unwrap().port();
        let accepted = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&accepted);
        let accept = tokio::spawn(async move {
            if tokio::time::timeout(Duration::from_millis(200), limited.accept())
                .await
                .is_ok()
            {
                flag.store(true, Ordering::Relaxed);
            }
        });
        let limit_dir = tempfile::tempdir().unwrap();
        let limit_conf = limit_dir.path().join("nginx.conf");
        std::fs::write(
            &limit_conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 4;
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ proxy_pass http://127.0.0.1:{limited_port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let limited_config = crate::config::load(&limit_conf).unwrap();
        let too_big = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_LENGTH, "5")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            too_big,
            Bytes::from_static(b"hello"),
            7,
            peer,
            local,
            &limited_config,
            &limited_config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
        accept.await.unwrap();
        assert!(!accepted.load(Ordering::Relaxed));
    }

    #[tokio::test]
    async fn http3_grpc_forwards_body_and_keeps_trailers() {
        use http_body_util::BodyExt as _;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let mut connection = h2::server::handshake(socket).await.unwrap();
            let Some(Ok((request, mut respond))) = connection.accept().await else {
                return;
            };
            let (_parts, mut body) = request.into_parts();
            let mut payload = Vec::new();
            while let Some(chunk) = body.data().await {
                let Ok(chunk) = chunk else { break };
                let _ = body.flow_control().release_capacity(chunk.len());
                payload.extend_from_slice(&chunk);
            }
            *recorded.lock().unwrap() = payload;
            let response = Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send = respond.send_response(response, false).unwrap();
            send.send_data(Bytes::from_static(b"pong"), false).unwrap();
            let mut trailers = HeaderMap::new();
            trailers.insert("grpc-status", "0".parse().unwrap());
            send.send_trailers(trailers).unwrap();
            while connection.accept().await.is_some() {}
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ grpc_pass grpc://127.0.0.1:{port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/demo.Svc/Call")
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::CONTENT_LENGTH, "4")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            request,
            Bytes::from_static(b"ping"),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        let mut data = Vec::new();
        let mut status = None;
        while let Some(frame) = body.frame().await {
            let frame = frame.unwrap();
            if let Some(chunk) = frame.data_ref() {
                data.extend_from_slice(chunk);
            } else if let Some(trailers) = frame.trailers_ref() {
                status = trailers
                    .get("grpc-status")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string);
            }
        }
        assert_eq!(data, b"pong");
        assert_eq!(status.as_deref(), Some("0"));
        assert_eq!(seen.lock().unwrap().as_slice(), b"ping");
    }

    #[tokio::test]
    async fn http3_fastcgi_forwards_buffered_body() {
        use http_body_util::BodyExt as _;

        fn fcgi_record(kind: u8, content: &[u8]) -> Vec<u8> {
            let pad = (8 - (content.len() % 8)) % 8;
            let mut out = vec![1, kind, 0, 1];
            out.extend_from_slice(&(content.len() as u16).to_be_bytes());
            out.push(pad as u8);
            out.push(0);
            out.extend_from_slice(content);
            out.resize(out.len() + pad, 0);
            out
        }

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::<u8>::new()));
        let recorded = Arc::clone(&seen);
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut raw = Vec::new();
            let mut tmp = [0u8; 1024];
            loop {
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&tmp[..n]);
                if raw
                    .windows(8)
                    .any(|window| window == [1, 5, 0, 1, 0, 0, 0, 0])
                {
                    break;
                }
            }
            *recorded.lock().unwrap() = raw;
            let page =
                "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 9\r\n\r\nfast-body";
            let mut reply = fcgi_record(6, page.as_bytes());
            reply.extend(fcgi_record(3, &[0, 0, 0, 0, 0, 0, 0, 0]));
            socket.write_all(&reply).await.unwrap();
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{ fastcgi_pass 127.0.0.1:{port}; }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/app")
            .header(header::CONTENT_LENGTH, "4")
            .body(())
            .unwrap();
        let (response, _) = answer_h3_inner(
            request,
            Bytes::from_static(b"ping"),
            7,
            peer,
            local,
            &config,
            &config.sites,
            &live,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(body.as_ref(), b"fast-body");
        let recorded = seen.lock().unwrap().clone();
        let dump = String::from_utf8_lossy(&recorded);
        assert!(dump.contains("ping"), "{dump}");
    }

    #[tokio::test]
    async fn http3_ignore_client_abort_drains_upstream_when_route_is_cancelled() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let started = Arc::new(tokio::sync::Notify::new());
        let release = Arc::new(tokio::sync::Notify::new());
        let wrote = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ready = Arc::clone(&started);
        let go = Arc::clone(&release);
        let flag = Arc::clone(&wrote);
        let upstream = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let mut got = Vec::new();
            loop {
                let n = sock.read(&mut buf).await.unwrap();
                assert!(n > 0);
                got.extend_from_slice(&buf[..n]);
                if got.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            ready.notify_one();
            go.notified().await;
            let payload = vec![b'x'; 64 * 1024];
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                payload.len()
            );
            let exchange = async {
                sock.write_all(head.as_bytes()).await?;
                sock.write_all(&payload).await?;
                let mut tmp = [0u8; 1];
                let n = sock.read(&mut tmp).await?;
                Ok::<usize, std::io::Error>(n)
            };
            if tokio::time::timeout(Duration::from_secs(2), exchange)
                .await
                .is_ok_and(|result| matches!(result, Ok(0)))
            {
                flag.store(true, Ordering::Relaxed);
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    server {{
                        listen 127.0.0.1:0;
                        location / {{
                            proxy_pass http://127.0.0.1:{port};
                            proxy_ignore_client_abort on;
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let live = extra::Live::new();
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        let local: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let request = Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_LENGTH, "2")
            .body(())
            .unwrap();
        let route = tokio::spawn(async move {
            answer_h3_inner(
                request,
                Bytes::from_static(b"hi"),
                7,
                peer,
                local,
                &config,
                &config.sites,
                &live,
            )
            .await
        });
        tokio::time::timeout(Duration::from_secs(2), started.notified())
            .await
            .unwrap();
        route.abort();
        release.notify_one();
        upstream.await.unwrap();
        assert!(
            wrote.load(Ordering::Relaxed),
            "апстрим должен дописать тело после отмены маршрута"
        );
    }

    #[tokio::test]
    async fn oversized_buffered_trailer_or_unchunked_response_is_rejected() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream = listener.local_addr().unwrap();
        let payload = vec![b'z'; 256 * 1024];

        let upstream_task = tokio::spawn(async move {
            for _ in 0..4 {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let mut head = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    let Ok(n) = socket.read(&mut tmp).await else {
                        return;
                    };
                    if n == 0 {
                        return;
                    }
                    head.extend_from_slice(&tmp[..n]);
                    if head.windows(4).any(|part| part == b"\r\n\r\n") {
                        break;
                    }
                }
                let text = String::from_utf8_lossy(&head);
                let path = text.split_whitespace().nth(1).unwrap_or("/");
                let (body, trailered) = if path.contains("big") {
                    (&payload[..], !path.starts_with("/off"))
                } else {
                    (&b"small"[..], !path.starts_with("/off"))
                };
                let mut wire =
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n"
                        .to_vec();
                if trailered {
                    wire.extend_from_slice(b"Trailer: x-check\r\n");
                }
                wire.extend_from_slice(b"\r\n");
                for part in body.chunks(16 * 1024) {
                    wire.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                    wire.extend_from_slice(part);
                    wire.extend_from_slice(b"\r\n");
                }
                wire.extend_from_slice(b"0\r\n");
                if trailered {
                    wire.extend_from_slice(b"x-check: yes\r\n");
                }
                wire.extend_from_slice(b"\r\n");
                let _ = socket.write_all(&wire).await;
            }
        });

        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    client_max_body_size 64k;
                    proxy_connect_timeout 2s;
                    proxy_read_timeout 5s;
                    server {{
                        listen 127.0.0.1:0;
                        location /off/ {{
                            chunked_transfer_encoding off;
                            proxy_pass http://{upstream};
                        }}
                        location / {{
                            proxy_pass_trailers on;
                            proxy_pass http://{upstream};
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = crate::config::load(&conf).unwrap();
        let (addr, shutdown, serve) = bind_conf_server(config).await;

        let (status, _, body) = h1_parsed(
            addr,
            "GET /big HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            matches!(
                status,
                StatusCode::BAD_GATEWAY | StatusCode::PAYLOAD_TOO_LARGE
            ),
            "огромный ответ с трейлерами должен отклоняться: {status} ({} байт)",
            body.len()
        );
        assert!(body.len() < 1024, "тело не должно буферизоваться целиком");

        let (status, _, body) = h1_parsed(
            addr,
            "GET /small HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"small");

        let (status, _, body) = h1_parsed(
            addr,
            "GET /off/big HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            matches!(
                status,
                StatusCode::BAD_GATEWAY | StatusCode::PAYLOAD_TOO_LARGE
            ),
            "огромный ответ без chunked должен отклоняться: {status} ({} байт)",
            body.len()
        );
        assert!(body.len() < 1024, "тело не должно буферизоваться целиком");

        let (status, _, body) = h1_parsed(
            addr,
            "GET /off/small HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, b"small");

        shutdown.cancel();
        serve.await.unwrap();
        tokio::time::timeout(Duration::from_secs(5), upstream_task)
            .await
            .unwrap()
            .unwrap();
    }
}
