//! Parser/runtime tests for the bounded nginx `charset` filter subset
//! (`charset`, `source_charset`, `override_charset`, `charset_types`).

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::{self, HeaderValue};
use hyper::{Method, Response, StatusCode, Version};

use super::charset;
use super::{polish, OutMeta};
use crate::config::{Config, ConfigError, Location, LocationKind, Reply};
use crate::http::RespBody;

const UTF8_PRIVET: &[u8] = &[
    0xD0, 0x9F, 0xD1, 0x80, 0xD0, 0xB8, 0xD0, 0xB2, 0xD0, 0xB5, 0xD1, 0x82,
];
const CP1251_PRIVET: &[u8] = &[0xCF, 0xF0, 0xE8, 0xE2, 0xE5, 0xF2];
const KOI8R_PRIVET: &[u8] = &[0xF0, 0xD2, 0xC9, 0xD7, 0xC5, 0xD4];

// ---------------------------------------------------------------------------
// Parser/config tests
// ---------------------------------------------------------------------------

fn load_config(
    http_directives: &str,
    server_directives: &str,
    location_a: &str,
    location_b: &str,
) -> Result<Config, ConfigError> {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(&www).unwrap();
    let root = www.display().to_string().replace('\\', "/");
    let text = format!(
        "events {{ worker_connections 8; }}\nhttp {{\n{http_directives}\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\n{server_directives}\nlocation /a {{ {location_a} }}\nlocation /b {{ {location_b} }}\n}}\n}}\n"
    );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    crate::config::load(&path)
}

fn prefix<'a>(config: &'a Config, path: &str) -> &'a Location {
    config.sites[0]
        .locations
        .iter()
        .find(
            |location| matches!(&location.kind, LocationKind::Prefix { path: p, .. } if p == path),
        )
        .unwrap_or_else(|| panic!("нет location {path}"))
}

fn type_list(types: &[String]) -> Vec<&str> {
    types.iter().map(String::as_str).collect()
}

#[test]
fn charset_defaults_are_off_with_nginx_default_types() {
    let config = load_config("", "", "", "").unwrap();
    let body = &prefix(&config, "/a").reply.body;
    assert_eq!(body.charset, None);
    assert!(!body.charset_utf8);
    assert_eq!(body.source_charset, None);
    assert!(!body.override_charset);
    assert_eq!(
        type_list(&body.charset_types),
        vec![
            "text/html",
            "text/xml",
            "text/plain",
            "text/vnd.wap.wml",
            "application/javascript",
            "application/rss+xml"
        ]
    );
    assert_eq!(body.charset_types, charset::default_types());
}

#[test]
fn charset_inherits_http_server_location_and_local_replaces() {
    let config = load_config(
        "charset windows-1251;\nsource_charset utf-8;\noverride_charset on;\ncharset_types text/plain;",
        "override_charset off;",
        "",
        "charset koi8-r;\nsource_charset koi8-r;\ncharset_types text/css;",
    )
    .unwrap();
    // http -> server: charset/source_charset/charset_types наследуются, а
    // override_charset на server перекрывает http.
    let server = &config.sites[0].reply.body;
    assert_eq!(server.charset.as_deref(), Some("windows-1251"));
    assert_eq!(server.source_charset.as_deref(), Some("utf-8"));
    assert!(!server.override_charset);
    assert_eq!(type_list(&server.charset_types), vec!["text/plain"]);
    // server -> location /a: всё унаследовано.
    let a = &prefix(&config, "/a").reply.body;
    assert_eq!(a.charset.as_deref(), Some("windows-1251"));
    assert_eq!(a.source_charset.as_deref(), Some("utf-8"));
    assert!(!a.override_charset);
    assert_eq!(type_list(&a.charset_types), vec!["text/plain"]);
    // location /b: собственные значения заменяют унаследованные.
    let b = &prefix(&config, "/b").reply.body;
    assert_eq!(b.charset.as_deref(), Some("koi8-r"));
    assert_eq!(b.source_charset.as_deref(), Some("koi8-r"));
    assert_eq!(type_list(&b.charset_types), vec!["text/css"]);
    assert!(!b.charset_utf8);
}

#[test]
fn charset_off_overrides_inherited_value_and_allows_child_to_set_again() {
    let config = load_config(
        "charset windows-1251;\nsource_charset utf-8;\noverride_charset on;",
        "charset off;",
        "",
        "charset koi8-r;",
    )
    .unwrap();
    let server = &config.sites[0].reply.body;
    assert_eq!(server.charset, None);
    assert!(!server.charset_utf8);
    // source_charset/override_charset при charset off наследуются как есть.
    assert_eq!(server.source_charset.as_deref(), Some("utf-8"));
    assert!(server.override_charset);
    assert_eq!(prefix(&config, "/a").reply.body.charset, None);
    assert_eq!(
        prefix(&config, "/b").reply.body.charset.as_deref(),
        Some("koi8-r")
    );
}

#[test]
fn charset_utf8_keeps_legacy_flag_and_off_clears_it() {
    let config = load_config("", "", "charset utf-8;", "charset off;").unwrap();
    let a = &prefix(&config, "/a").reply.body;
    assert_eq!(a.charset.as_deref(), Some("utf-8"));
    assert!(a.charset_utf8);
    let b = &prefix(&config, "/b").reply.body;
    assert_eq!(b.charset, None);
    assert!(!b.charset_utf8);
}

#[test]
fn duplicate_charset_directives_on_one_level_are_rejected() {
    for directive in [
        "charset utf-8; charset koi8-r;",
        "source_charset utf-8; source_charset koi8-r;",
        "override_charset on; override_charset off;",
    ] {
        let err = load_config("", "", directive, "").unwrap_err().to_string();
        let name = directive.split_whitespace().next().unwrap();
        assert!(err.contains(name), "{directive} -> {err}");
        assert!(err.contains("повторяется"), "{directive} -> {err}");
    }
    // Повтор на разных уровнях (http + location) разрешён и является override.
    let config = load_config(
        "charset windows-1251;",
        "",
        "charset koi8-r;",
        "charset windows-1252;",
    )
    .unwrap();
    assert_eq!(
        prefix(&config, "/a").reply.body.charset.as_deref(),
        Some("koi8-r")
    );
    assert_eq!(
        prefix(&config, "/b").reply.body.charset.as_deref(),
        Some("windows-1252")
    );
}

#[test]
fn charset_types_replaces_inherited_on_first_local_and_accumulates_same_level() {
    let config = load_config(
        "charset_types text/plain;",
        "",
        "charset_types text/css; charset_types application/json;",
        "charset_types *; charset_types text/plain;",
    )
    .unwrap();
    assert_eq!(
        type_list(&prefix(&config, "/a").reply.body.charset_types),
        vec!["text/css", "application/json"]
    );
    // `*` поглощает список; последующие директивы того же уровня игнорируются.
    assert_eq!(
        type_list(&prefix(&config, "/b").reply.body.charset_types),
        vec!["*"]
    );
}

#[test]
fn unsupported_charset_names_and_charset_map_are_explicit_errors() {
    for directive in [
        "charset utf-16;",
        "charset no-such-charset;",
        "source_charset no-such-charset;",
        "source_charset utf-16;",
    ] {
        let err = load_config("", "", directive, "").unwrap_err().to_string();
        let name = directive.split_whitespace().next().unwrap();
        assert!(err.contains(name), "{directive} -> {err}");
        assert!(err.contains("не поддерживается"), "{directive} -> {err}");
    }
    let err = load_config("", "", "charset_map koi8-r utf-8;", "")
        .unwrap_err()
        .to_string();
    assert!(err.contains("charset_map"), "{err}");
    assert!(err.contains("ещё не принимается"), "{err}");
    let err = load_config("", "", "source_charset off;", "")
        .unwrap_err()
        .to_string();
    assert!(err.contains("source_charset"), "{err}");
    assert!(err.contains("off"), "{err}");
}

// ---------------------------------------------------------------------------
// Runtime tests (reply::polish -> charset header/body filter)
// ---------------------------------------------------------------------------

fn charset_reply(
    charset_name: Option<&str>,
    source: Option<&str>,
    override_charset: bool,
    types: Option<&[&str]>,
) -> Reply {
    let mut reply = Reply::default();
    reply.body.charset = charset_name.map(str::to_string);
    reply.body.source_charset = source.map(str::to_string);
    reply.body.override_charset = override_charset;
    if let Some(types) = types {
        reply.body.charset_types = types.iter().map(|item| (*item).to_string()).collect();
    }
    reply
}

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

fn content_type(response: &Response<RespBody>) -> String {
    response
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string()
}

async fn rendered_with_method(
    response: Response<RespBody>,
    reply: &Reply,
    max_body: u64,
    method: &Method,
) -> Response<RespBody> {
    let headers = response.headers().clone();
    let meta = OutMeta {
        method,
        version: Version::HTTP_11,
        headers: &headers,
        proxied: false,
    };
    polish(response, &meta, reply, max_body).await
}

async fn rendered(
    response: Response<RespBody>,
    reply: &Reply,
    max_body: u64,
) -> Response<RespBody> {
    rendered_with_method(response, reply, max_body, &Method::GET).await
}

async fn body_of(response: Response<RespBody>) -> Vec<u8> {
    response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec()
}

#[tokio::test]
async fn charset_without_source_only_sets_the_content_type() {
    let reply = charset_reply(Some("windows-1251"), None, false, None);
    let response = rendered(page(UTF8_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=windows-1251");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn charset_windows1251_recodes_utf8_body_and_recomputes_length() {
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    let response = rendered(page(UTF8_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=windows-1251");
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap(),
        "6"
    );
    assert_eq!(body_of(response).await, CP1251_PRIVET);
}

#[tokio::test]
async fn charset_koi8r_recodes_utf8_body() {
    let reply = charset_reply(Some("koi8-r"), Some("UTF-8"), false, None);
    let response = rendered(page(UTF8_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=koi8-r");
    assert_eq!(body_of(response).await, KOI8R_PRIVET);
}

#[tokio::test]
async fn charset_utf8_recodes_from_windows1251_and_koi8r() {
    let reply = charset_reply(Some("utf-8"), Some("windows-1251"), false, None);
    let response = rendered(page(CP1251_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=utf-8");
    assert_eq!(body_of(response).await, UTF8_PRIVET);

    let reply = charset_reply(Some("utf-8"), Some("koi8-r"), false, None);
    let response = rendered(page(KOI8R_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=utf-8");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn source_equal_to_destination_only_sets_the_header() {
    let reply = charset_reply(Some("windows-1251"), Some("windows-1251"), false, None);
    let response = rendered(page(CP1251_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=windows-1251");
    assert_eq!(body_of(response).await, CP1251_PRIVET);
}

#[tokio::test]
async fn override_off_leaves_a_response_with_charset_untouched() {
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    let response = rendered(page(UTF8_PRIVET, "text/html; charset=utf-8"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/html; charset=utf-8");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn override_on_uses_the_response_charset_as_source() {
    let reply = charset_reply(Some("windows-1251"), Some("koi8-r"), true, None);
    let response = rendered(page(UTF8_PRIVET, "text/html; charset=utf-8"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/html; charset=windows-1251");
    assert_eq!(body_of(response).await, CP1251_PRIVET);

    // override_charset on + source_charset не задан: исходная кодировка берётся
    // из Content-Type, а не из source_charset.
    let reply = charset_reply(Some("utf-8"), None, true, None);
    let response = rendered(
        page(KOI8R_PRIVET, "text/plain; charset=KOI8-R"),
        &reply,
        1024,
    )
    .await;
    assert_eq!(content_type(&response), "text/plain; charset=utf-8");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn override_on_drops_parameters_after_charset_like_nginx() {
    let reply = charset_reply(Some("windows-1251"), None, true, None);
    let response = rendered(
        page(UTF8_PRIVET, "text/html; charset=utf-8; boundary=x"),
        &reply,
        1024,
    )
    .await;
    assert_eq!(content_type(&response), "text/html; charset=windows-1251");
    assert_eq!(body_of(response).await, CP1251_PRIVET);
}

#[tokio::test]
async fn override_on_with_unknown_source_charset_leaves_everything_untouched() {
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), true, None);
    let response = rendered(
        page(UTF8_PRIVET, "text/plain; charset=x-unknown"),
        &reply,
        1024,
    )
    .await;
    assert_eq!(content_type(&response), "text/plain; charset=x-unknown");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn charset_types_gates_responses_without_a_charset() {
    // По умолчанию действует список nginx: text/css в него не входит, а
    // application/octet-stream — тем более.
    for mime in ["application/octet-stream", "text/css", "application/json"] {
        let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
        let response = rendered(page(UTF8_PRIVET, mime), &reply, 1024).await;
        assert_eq!(content_type(&response), mime);
        assert_eq!(body_of(response).await, UTF8_PRIVET, "{mime}");
    }

    let reply = charset_reply(
        Some("windows-1251"),
        Some("utf-8"),
        false,
        Some(&["text/css"]),
    );
    let response = rendered(page(UTF8_PRIVET, "text/css"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/css; charset=windows-1251");
    assert_eq!(body_of(response).await, CP1251_PRIVET);

    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, Some(&["*"]));
    let response = rendered(page(UTF8_PRIVET, "application/octet-stream"), &reply, 1024).await;
    assert_eq!(
        content_type(&response),
        "application/octet-stream; charset=windows-1251"
    );
    assert_eq!(body_of(response).await, CP1251_PRIVET);

    // charset_types не проверяется, когда charset уже есть в ответе
    // (override_charset on): даже не-текстовый MIME перекодируется.
    let reply = charset_reply(Some("windows-1251"), None, true, None);
    let response = rendered(
        page(UTF8_PRIVET, "application/octet-stream; charset=utf-8"),
        &reply,
        1024,
    )
    .await;
    assert_eq!(
        content_type(&response),
        "application/octet-stream; charset=windows-1251"
    );
    assert_eq!(body_of(response).await, CP1251_PRIVET);
}

#[tokio::test]
async fn charset_is_disabled_by_default_and_without_a_content_type() {
    let reply = Reply::default();
    let response = rendered(page(UTF8_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain");
    assert_eq!(body_of(response).await, UTF8_PRIVET);

    // source_charset без charset ничего не делает.
    let reply = charset_reply(None, Some("utf-8"), true, None);
    let response = rendered(page(UTF8_PRIVET, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain");
    assert_eq!(body_of(response).await, UTF8_PRIVET);

    // Нет Content-Type — фильтр не подключается (nginx NGX_DECLINED).
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    let mut response = page(UTF8_PRIVET, "text/plain");
    response.headers_mut().remove(header::CONTENT_TYPE);
    let response = rendered(response, &reply, 1024).await;
    assert!(response.headers().get(header::CONTENT_TYPE).is_none());
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn content_encoding_disables_the_conversion() {
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    let mut response = page(UTF8_PRIVET, "text/plain");
    response
        .headers_mut()
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let response = rendered(response, &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn unbuffered_or_too_large_bodies_are_not_retyped() {
    // Неизвестная длина (chunked/стриминг): заголовок тоже не переписываем.
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    let mut response = page(UTF8_PRIVET, "text/plain");
    response.headers_mut().remove(header::CONTENT_LENGTH);
    let response = rendered(response, &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain");
    assert_eq!(body_of(response).await, UTF8_PRIVET);

    // Content-Length == max_body не буферизуется (строгое `<`, как sub_filter).
    let response = rendered(page(UTF8_PRIVET, "text/plain"), &reply, 12).await;
    assert_eq!(content_type(&response), "text/plain");
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn head_rewrites_the_header_but_never_the_body() {
    let reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    let response =
        rendered_with_method(page(UTF8_PRIVET, "text/plain"), &reply, 1024, &Method::HEAD).await;
    assert_eq!(content_type(&response), "text/plain; charset=windows-1251");
    // NGINR не пересчитывает Content-Length для HEAD (документированное отличие
    // от потокового nginx); тело HEAD не отдаётся и не перекодируется.
    assert_eq!(body_of(response).await, UTF8_PRIVET);
}

#[tokio::test]
async fn redirects_do_not_get_a_charset_parameter() {
    for status in [StatusCode::MOVED_PERMANENTLY, StatusCode::FOUND] {
        let reply = charset_reply(Some("windows-1251"), None, false, None);
        let mut response = page(b"redirect", "text/plain");
        *response.status_mut() = status;
        let response = rendered(response, &reply, 1024).await;
        assert_eq!(content_type(&response), "text/plain", "{status}");
    }
}

#[tokio::test]
async fn charset_conversion_runs_after_sub_filter() {
    let mut reply = charset_reply(Some("windows-1251"), Some("utf-8"), false, None);
    reply.body.sub_types = vec!["text/plain".to_string()];
    reply.body.sub_filters.push(crate::config::SubFilter {
        search: crate::vars::Template::literal("world"),
        replacement: crate::vars::Template::literal("MIR"),
    });
    let mut input = UTF8_PRIVET.to_vec();
    input.extend_from_slice(b" world");
    let response = rendered(page(&input, "text/plain"), &reply, 1024).await;
    assert_eq!(content_type(&response), "text/plain; charset=windows-1251");
    let mut expected = CP1251_PRIVET.to_vec();
    expected.extend_from_slice(b" MIR");
    assert_eq!(body_of(response).await, expected);
}
