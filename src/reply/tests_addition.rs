//! P2-02b: заголовки `ngx_http_addition_filter_module`.
//!
//! Модуль самодостаточный (`mod tests_addition;` подключается из
//! `src/reply/mod.rs` под `#[cfg(test)]`): приватные helpers `tests.rs` не
//! используются.

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, StatusCode, Version};

use super::body::edit_body;
use super::OutMeta;
use crate::config::{BodyEdit, BodyJail, FileBase, LocationKind, SubFilter};
use crate::http::RespBody;

const LAST_MODIFIED: &str = "Wed, 21 Oct 2015 07:28:00 GMT";

fn page(body: &[u8], content_type: &str) -> Response<RespBody> {
    let mut response = Response::new(
        Full::new(Bytes::from(body.to_vec()))
            .map_err(|err| match err {})
            .boxed(),
    );
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_str(content_type).unwrap(),
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    response
}

fn validators(mut response: Response<RespBody>) -> Response<RespBody> {
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("\"strong\""));
    response
        .headers_mut()
        .insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    response.headers_mut().insert(
        header::LAST_MODIFIED,
        HeaderValue::from_static(LAST_MODIFIED),
    );
    response
}

struct Fixture {
    _dir: tempfile::TempDir,
    edit: BodyEdit,
}

#[allow(clippy::field_reassign_with_default)]
fn fixture(before: Option<&str>, after: Option<&str>, types: &[&str]) -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("head.txt"), b"HEAD").unwrap();
    std::fs::write(dir.path().join("tail.txt"), b"TAIL").unwrap();
    let mut edit = BodyEdit::default();
    edit.before = before.map(str::to_string);
    edit.after = after.map(str::to_string);
    edit.addition_types = types.iter().map(|item| (*item).to_string()).collect();
    edit.doc_uri = "/page.html".to_string();
    edit.jail = Some(BodyJail {
        base: FileBase::Root(dir.path().to_path_buf()),
        kind: LocationKind::Prefix {
            path: "/".to_string(),
            skip_regex: false,
        },
    });
    Fixture { _dir: dir, edit }
}

async fn apply(
    edit: &BodyEdit,
    response: Response<RespBody>,
    method: Method,
) -> Response<RespBody> {
    let request_headers = HeaderMap::new();
    let meta = OutMeta {
        method: &method,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    edit_body(response, &meta, edit, 4096).await
}

async fn body_bytes(response: Response<RespBody>) -> Bytes {
    response.into_body().collect().await.unwrap().to_bytes()
}

#[tokio::test]
async fn engaged_get_rewrites_validators_and_recomputes_content_length() {
    let fixture = fixture(Some("/head.txt"), Some("/tail.txt"), &[]);
    let response = validators(page(b"PAGE", "text/html"));
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        response.headers().get(header::ETAG).unwrap(),
        "W/\"strong\""
    );
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());
    assert_eq!(
        response.headers().get(header::LAST_MODIFIED).unwrap(),
        LAST_MODIFIED
    );
    assert_eq!(
        response.headers().get(header::CONTENT_LENGTH).unwrap(),
        "12"
    );
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADPAGETAIL");
}

#[tokio::test]
async fn engaged_get_uses_only_the_configured_side() {
    for (before, after, content_type, want_body) in [
        (Some("/head.txt"), None, "text/html", "HEADPAGE"),
        (
            None,
            Some("/tail.txt"),
            "text/html; charset=utf-8",
            "PAGETAIL",
        ),
    ] {
        let fixture = fixture(before, after, &[]);
        let response = validators(page(b"PAGE", content_type));
        let response = apply(&fixture.edit, response, Method::GET).await;
        let label = format!("{before:?} {after:?} {content_type}");
        assert_eq!(
            response.headers().get(header::ETAG).unwrap(),
            "W/\"strong\"",
            "{label}"
        );
        assert!(
            response.headers().get(header::ACCEPT_RANGES).is_none(),
            "{label}"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "8",
            "{label}"
        );
        assert_eq!(
            body_bytes(response).await.as_ref(),
            want_body.as_bytes(),
            "{label}"
        );
    }
}

#[tokio::test]
async fn engaged_head_keeps_length_bump_and_rewrites_validators() {
    for (before, after, want_len) in [
        (Some("/head.txt"), Some("/tail.txt"), "12"),
        (Some("/head.txt"), None, "8"),
        (None, Some("/tail.txt"), "8"),
    ] {
        let fixture = fixture(before, after, &[]);
        let response = validators(page(b"PAGE", "text/html"));
        let response = apply(&fixture.edit, response, Method::HEAD).await;
        let label = format!("{before:?} {after:?}");
        assert_eq!(response.status(), StatusCode::OK, "{label}");
        assert_eq!(
            response.headers().get(header::ETAG).unwrap(),
            "W/\"strong\"",
            "{label}"
        );
        assert!(
            response.headers().get(header::ACCEPT_RANGES).is_none(),
            "{label}"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            want_len,
            "{label}"
        );
        // HEAD не сканирует и не склеивает тело; на провод hyper его не отправит.
        assert_eq!(body_bytes(response).await.as_ref(), b"PAGE", "{label}");
    }
}

#[tokio::test]
async fn addition_weakens_only_strong_quoted_etags() {
    let fixture = fixture(Some("/head.txt"), Some("/tail.txt"), &[]);

    // Уже weak ETag остаётся без второго W/.
    let mut response = validators(page(b"PAGE", "text/html"));
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("W/\"weak\""));
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert_eq!(response.headers().get(header::ETAG).unwrap(), "W/\"weak\"");
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADPAGETAIL");

    // ETag отсутствовал — addition его не создаёт.
    let mut response = validators(page(b"PAGE", "text/html"));
    response.headers_mut().remove(header::ETAG);
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert!(response.headers().get(header::ETAG).is_none());
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());
    assert_eq!(
        response.headers().get(header::CONTENT_LENGTH).unwrap(),
        "12"
    );

    // ngx_http_weak_etag удаляет ETag не в кавычках, а не ослабляет его.
    let mut response = validators(page(b"PAGE", "text/html"));
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("unquoted"));
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert!(response.headers().get(header::ETAG).is_none());
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());

    // Несколько ETag: strong получает W/, weak сохраняется, порядок прежний.
    let mut response = validators(page(b"PAGE", "text/html"));
    response
        .headers_mut()
        .append(header::ETAG, HeaderValue::from_static("W/\"weak\""));
    let response = apply(&fixture.edit, response, Method::GET).await;
    let tags: Vec<&str> = response
        .headers()
        .get_all(header::ETAG)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .collect();
    assert_eq!(tags, vec!["W/\"strong\"", "W/\"weak\""]);
}

#[tokio::test]
async fn addition_not_engaged_leaves_headers_and_body_untouched() {
    type NotEngagedCase = (
        StatusCode,
        &'static str,
        &'static [&'static str],
        Option<&'static str>,
        Option<&'static str>,
    );
    let cases: [NotEngagedCase; 6] = [
        (
            StatusCode::PARTIAL_CONTENT,
            "text/html",
            &[],
            Some("/head.txt"),
            Some("/tail.txt"),
        ),
        (
            StatusCode::NOT_FOUND,
            "text/html",
            &[],
            Some("/head.txt"),
            Some("/tail.txt"),
        ),
        (
            StatusCode::OK,
            "application/octet-stream",
            &[],
            Some("/head.txt"),
            Some("/tail.txt"),
        ),
        (
            StatusCode::OK,
            "application/json",
            &["text/plain"],
            Some("/head.txt"),
            Some("/tail.txt"),
        ),
        (StatusCode::OK, "text/html", &[], None, None),
        (StatusCode::OK, "text/html", &[], Some(""), Some("")),
    ];
    for (status, content_type, types, before, after) in cases {
        let fixture = fixture(before, after, types);
        let mut response = validators(page(b"PAGE", content_type));
        *response.status_mut() = status;
        let response = apply(&fixture.edit, response, Method::GET).await;
        let label = format!("{status} {content_type} {before:?} {after:?}");
        assert_eq!(response.status(), status, "{label}");
        assert_eq!(
            response.headers().get(header::ETAG).unwrap(),
            "\"strong\"",
            "{label}"
        );
        assert_eq!(
            response.headers().get(header::ACCEPT_RANGES).unwrap(),
            "bytes",
            "{label}"
        );
        assert_eq!(
            response.headers().get(header::LAST_MODIFIED).unwrap(),
            LAST_MODIFIED,
            "{label}"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "4",
            "{label}"
        );
        assert_eq!(body_bytes(response).await.as_ref(), b"PAGE", "{label}");
    }
}

#[tokio::test]
async fn engaged_filter_rewrites_headers_even_when_insert_file_is_missing() {
    for method in [Method::GET, Method::HEAD] {
        let fixture = fixture(Some("/missing.txt"), None, &[]);
        let response = validators(page(b"PAGE", "text/html"));
        let response = apply(&fixture.edit, response, method.clone()).await;
        assert_eq!(
            response.headers().get(header::ETAG).unwrap(),
            "W/\"strong\"",
            "{method}"
        );
        assert!(
            response.headers().get(header::ACCEPT_RANGES).is_none(),
            "{method}"
        );
        assert_eq!(
            response.headers().get(header::CONTENT_LENGTH).unwrap(),
            "4",
            "{method}"
        );
        assert_eq!(body_bytes(response).await.as_ref(), b"PAGE", "{method}");
    }
}

#[tokio::test]
async fn engaged_get_without_source_content_length_keeps_length_unknown() {
    let fixture = fixture(Some("/head.txt"), Some("/tail.txt"), &[]);
    let mut response = validators(page(b"PAGE", "text/html"));
    response.headers_mut().remove(header::CONTENT_LENGTH);
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert_eq!(
        response.headers().get(header::ETAG).unwrap(),
        "W/\"strong\""
    );
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());
    assert!(response.headers().get(header::CONTENT_LENGTH).is_none());
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADPAGETAIL");
}

#[tokio::test]
async fn addition_plus_sub_filter_recomputes_length_and_weakens_etag_once() {
    let mut fixture = fixture(Some("/head.txt"), Some("/tail.txt"), &[]);
    fixture.edit.sub_filters.push(SubFilter {
        search: crate::vars::Template::literal("foo"),
        replacement: crate::vars::Template::literal("BAR"),
    });
    fixture.edit.sub_last_modified = true;

    let response = validators(page(b"foo foo", "text/html"));
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert_eq!(
        response.headers().get(header::ETAG).unwrap(),
        "W/\"strong\""
    );
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());
    assert_eq!(
        response.headers().get(header::LAST_MODIFIED).unwrap(),
        LAST_MODIFIED
    );
    assert_eq!(
        response.headers().get(header::CONTENT_LENGTH).unwrap(),
        "15"
    );
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADBAR fooTAIL");

    // off у sub_filter удаляет ETag/Last-Modified; addition уже не может их
    // вернуть, но Accept-Ranges всё ещё очищается, а длина остаётся точной.
    fixture.edit.sub_last_modified = false;
    let response = validators(page(b"foo foo", "text/html"));
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert!(response.headers().get(header::ETAG).is_none());
    assert!(response.headers().get(header::LAST_MODIFIED).is_none());
    assert!(response.headers().get(header::ACCEPT_RANGES).is_none());
    assert_eq!(
        response.headers().get(header::CONTENT_LENGTH).unwrap(),
        "15"
    );
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADBAR fooTAIL");
}

fn slash(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn response_header(response: &str, name: &str) -> Option<String> {
    let (head, _) = response.split_once("\r\n\r\n")?;
    for line in head.split("\r\n").skip(1) {
        let (key, value) = line.split_once(':')?;
        if key.eq_ignore_ascii_case(name) {
            return Some(value.trim().to_string());
        }
    }
    None
}

fn part(response: &str) -> &str {
    response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("")
}

async fn ask(addr: std::net::SocketAddr, method: &str, path: &str) -> String {
    use tokio::io::AsyncWriteExt;
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let request = format!("{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n");
    socket.write_all(request.as_bytes()).await.unwrap();
    let buf = tokio::time::timeout(
        std::time::Duration::from_secs(8),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn addition_template(raw: &str) -> crate::vars::Template {
    crate::vars::parse_template(raw, false, &std::collections::HashSet::new()).unwrap()
}

#[tokio::test]
async fn add_before_body_uri_template_inserts_the_expanded_file() {
    let mut fixture = fixture(None, None, &[]);
    fixture.edit.before_template = Some(addition_template("$uri"));
    fixture.edit.set_ssi_request_snapshot(
        "/head.txt".to_string(),
        String::new(),
        "/head.txt".to_string(),
        "GET".to_string(),
        String::new(),
        Vec::new(),
    );
    let response = validators(page(b"PAGE", "text/html"));
    let response = apply(&fixture.edit, response, Method::GET).await;
    assert_eq!(response.headers().get(header::CONTENT_LENGTH).unwrap(), "8");
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADPAGE");

    let response = validators(page(b"PAGE", "text/html"));
    let response = apply(&fixture.edit, response, Method::HEAD).await;
    assert_eq!(response.headers().get(header::CONTENT_LENGTH).unwrap(), "8");
    assert_eq!(body_bytes(response).await.as_ref(), b"PAGE");
}

#[tokio::test]
async fn add_after_body_http_and_document_uri_templates_expand() {
    let mut fixture = fixture(None, None, &[]);
    fixture.edit.after_template = Some(addition_template("/$http_x_file"));
    fixture.edit.set_ssi_request_snapshot(
        "/page.html".to_string(),
        String::new(),
        "/page.html".to_string(),
        "GET".to_string(),
        String::new(),
        vec![("x_file".to_string(), "tail.txt".to_string())],
    );
    let response = apply(&fixture.edit, page(b"PAGE", "text/html"), Method::GET).await;
    assert_eq!(body_bytes(response).await.as_ref(), b"PAGETAIL");

    fixture.edit.after_template = Some(addition_template("$document_uri"));
    fixture.edit.set_ssi_request_snapshot(
        "/tail.txt".to_string(),
        String::new(),
        "/tail.txt".to_string(),
        "GET".to_string(),
        String::new(),
        Vec::new(),
    );
    let response = apply(&fixture.edit, page(b"PAGE", "text/html"), Method::GET).await;
    assert_eq!(body_bytes(response).await.as_ref(), b"PAGETAIL");
}

#[tokio::test]
async fn expanded_addition_uri_that_leaves_root_is_treated_as_missing() {
    let mut fixture = fixture(None, None, &[]);
    std::fs::write(fixture._dir.path().join("secret.txt"), b"SECRET").unwrap();
    fixture.edit.before_template = Some(addition_template("$uri"));
    for uri in ["/../secret.txt", "http://127.0.0.1/head.txt", "head.txt"] {
        fixture.edit.set_ssi_request_snapshot(
            uri.to_string(),
            String::new(),
            uri.to_string(),
            "GET".to_string(),
            String::new(),
            Vec::new(),
        );
        let response = apply(&fixture.edit, page(b"PAGE", "text/html"), Method::GET).await;
        let body = body_bytes(response).await;
        assert_eq!(body.as_ref(), b"PAGE", "{uri}");
        assert!(!body.as_ref().windows(6).any(|window| window == b"SECRET"));
    }
}

#[tokio::test]
async fn literal_addition_uri_is_used_when_template_is_absent() {
    let fixture = fixture(Some("/head.txt"), Some("/tail.txt"), &[]);
    let response = apply(&fixture.edit, page(b"PAGE", "text/html"), Method::GET).await;
    assert_eq!(body_bytes(response).await.as_ref(), b"HEADPAGETAIL");
}

#[tokio::test]
async fn addition_headers_over_live_http_get_and_head() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    for name in ["add", "plain"] {
        std::fs::create_dir_all(www.join(name)).unwrap();
        std::fs::write(www.join(name).join("page.html"), b"PAGE").unwrap();
    }
    std::fs::write(www.join("head.txt"), b"HEAD").unwrap();
    std::fs::write(www.join("tail.txt"), b"TAIL").unwrap();
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\n\
location /add/ {{ add_before_body /head.txt; add_after_body /tail.txt; }}\n\
location /plain/ {{ }}\n}}\n}}\n"
    );
    let conf_path = dir.path().join("nginx.conf");
    std::fs::write(&conf_path, conf).unwrap();
    let config = crate::config::load(&conf_path).unwrap();
    let server = crate::server::Server::bind(config).await.unwrap();
    let addr = server.local_addr();
    let shutdown = tokio_util::sync::CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });

    let get = ask(addr, "GET", "/add/page.html").await;
    let head = ask(addr, "HEAD", "/add/page.html").await;
    let plain = ask(addr, "GET", "/plain/page.html").await;
    shutdown.cancel();
    task.await.unwrap();

    assert!(get.starts_with("HTTP/1.1 200"), "{get}");
    assert_eq!(part(&get), "HEADPAGETAIL", "{get}");
    assert_eq!(
        response_header(&get, "content-length").as_deref(),
        Some("12"),
        "{get}"
    );
    assert!(
        response_header(&get, "etag").is_some_and(|tag| tag.starts_with("W/\"")),
        "{get}"
    );

    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(part(&head), "", "{head}");
    assert_eq!(
        response_header(&head, "content-length").as_deref(),
        Some("12"),
        "{head}"
    );
    assert!(
        response_header(&head, "etag").is_some_and(|tag| tag.starts_with("W/\"")),
        "{head}"
    );

    // Без addition-директив заголовки остаются исходными: ETag static strong.
    assert_eq!(part(&plain), "PAGE", "{plain}");
    assert_eq!(
        response_header(&plain, "content-length").as_deref(),
        Some("4"),
        "{plain}"
    );
    assert!(
        response_header(&plain, "etag").is_some_and(|tag| tag.starts_with('"')),
        "{plain}"
    );
}
