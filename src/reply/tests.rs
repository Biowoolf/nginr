use std::io::Write;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use http_body_util::{BodyExt, Full};
use hyper::body::{Body, Frame};
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::{Method, Response, StatusCode, Version};

use super::gzip::collect_limited;
use super::headers::{
    apply_expires, expires_headers, http_date, parse_http_date, EXPIRES_EPOCH, EXPIRES_MAX,
    HTTP_DATE_MAX, MAX_AGE_TEN_YEARS,
};
use super::util::full_body;
use super::*;
use crate::config::{AddHeader, Expires, Reply};
use crate::http::RespBody;
use crate::trace;

#[test]
fn single_range_and_unsatisfiable() {
    assert!(matches!(
        classify_range(Some("bytes=0-3"), 10, 1),
        Ranges::One { start: 0, end: 3 }
    ));
    assert!(matches!(
        classify_range(Some("bytes=8-"), 10, 1),
        Ranges::One { start: 8, end: 9 }
    ));
    assert!(matches!(
        classify_range(Some("bytes=-3"), 10, 1),
        Ranges::One { start: 7, end: 9 }
    ));
    assert!(matches!(
        classify_range(Some("bytes=10-20"), 10, 1),
        Ranges::Unsatisfiable { len: 10 }
    ));
    assert!(matches!(
        classify_range(Some("bytes=0-1,2-3"), 10, 1),
        Ranges::Ignore
    ));
    assert!(matches!(
        classify_range(Some("bytes=0-1"), 10, 0),
        Ranges::Ignore
    ));
    assert!(matches!(classify_range(None, 10, 1), Ranges::Absent));
}

fn edited(search: &str, replacement: &str, once: bool, types: &[&str]) -> Reply {
    let mut reply = Reply::default();
    reply.body.sub_filters.push(crate::config::SubFilter {
        search: crate::vars::Template::literal(search.to_ascii_lowercase()),
        replacement: crate::vars::Template::literal(replacement),
    });
    reply.body.sub_once = once;
    reply.body.sub_types = types.iter().map(|item| (*item).to_string()).collect();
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
        header::HeaderValue::from_str(content_type).unwrap(),
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_str(&body.len().to_string()).unwrap(),
    );
    response
}

fn meta(headers: &HeaderMap) -> OutMeta<'_> {
    OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers,
        proxied: false,
    }
}

async fn rendered(
    response: Response<RespBody>,
    reply: &Reply,
    max_body: u64,
) -> Response<RespBody> {
    let headers = response.headers().clone();
    polish(response, &meta(&headers), reply, max_body).await
}

#[tokio::test]
async fn sub_filter_once_leaves_the_second_match() {
    let reply = edited("foo", "BAR", true, &["text/html"]);
    let response = rendered(page(b"foo foo", "text/html"), &reply, 1024).await;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), b"BAR foo");
}

#[tokio::test]
async fn sub_filter_off_replaces_every_non_overlapping_match() {
    let reply = edited("foo", "BAR", false, &["text/html"]);
    let response = rendered(page(b"foo foo", "text/html"), &reply, 1024).await;
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), b"BAR BAR");
}

#[tokio::test]
async fn text_html_matches_when_the_type_list_names_something_else() {
    let reply = edited("foo", "BAR", true, &["text/plain"]);
    let html = rendered(page(b"foo", "text/html"), &reply, 1024).await;
    let html = html.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(html.as_ref(), b"BAR");
    let css = rendered(page(b"foo", "text/css"), &reply, 1024).await;
    let css = css.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(css.as_ref(), b"foo");
}

#[tokio::test]
async fn replacement_crlf_stays_in_the_body() {
    let reply = edited("Z", "a\r\nX-Injected: 1", true, &["text/html"]);
    let response = rendered(page(b"Z", "text/html"), &reply, 1024).await;
    assert!(response.headers().get("x-injected").is_none());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), b"a\r\nX-Injected: 1");
}

fn add_sub(reply: &mut Reply, search: &str, replacement: &str) {
    reply.body.sub_filters.push(crate::config::SubFilter {
        search: crate::vars::Template::literal(search.to_string()),
        replacement: crate::vars::Template::literal(replacement),
    });
    reply.body.sub_types = vec!["text/html".to_string()];
}

fn with_validators(mut response: Response<RespBody>) -> Response<RespBody> {
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("\"strong\""));
    response.headers_mut().insert(
        header::LAST_MODIFIED,
        HeaderValue::from_static("Wed, 21 Oct 2015 07:28:00 GMT"),
    );
    response
}

#[tokio::test]
async fn sub_filter_multiple_pairs_scan_once_left_to_right_without_rescan() {
    // При совпадении в одной позиции побеждает пара, заданная раньше;
    // проход идёт по исходному телу, а не по результату предыдущей замены.
    let mut longest_first = Reply::default();
    add_sub(&mut longest_first, "aa", "X");
    add_sub(&mut longest_first, "a", "Y");
    longest_first.body.sub_once = false;
    let out = rendered(page(b"aaa", "text/html"), &longest_first, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"XY"
    );

    let mut shortest_first = Reply::default();
    add_sub(&mut shortest_first, "a", "Y");
    add_sub(&mut shortest_first, "aa", "X");
    shortest_first.body.sub_once = false;
    let out = rendered(page(b"aaa", "text/html"), &shortest_first, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"YYY"
    );

    let mut chain = Reply::default();
    add_sub(&mut chain, "foo", "bar");
    add_sub(&mut chain, "bar", "baz");
    chain.body.sub_once = false;
    let out = rendered(page(b"foo bar", "text/html"), &chain, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"bar baz"
    );
    let out = rendered(page(b"foo", "text/html"), &chain, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"bar"
    );

    // once — по одному применению каждой пары, а не «только первая замена».
    let mut once = Reply::default();
    add_sub(&mut once, "foo", "1");
    add_sub(&mut once, "bar", "2");
    once.body.sub_once = true;
    let out = rendered(page(b"foo foo bar bar", "text/html"), &once, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"1 foo 2 bar"
    );

    // Одинаковые пары — отдельные элементы массива nginx: каждая применяется
    // один раз, пока once не исчерпает все пары.
    let mut duplicate = Reply::default();
    add_sub(&mut duplicate, "x", "1");
    add_sub(&mut duplicate, "x", "2");
    duplicate.body.sub_once = true;
    let out = rendered(page(b"x x x", "text/html"), &duplicate, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"1 2 x"
    );

    let mut caseless = Reply::default();
    add_sub(&mut caseless, "FOO", "BAR");
    caseless.body.sub_once = false;
    let out = rendered(page(b"foo FoO FOO", "text/html"), &caseless, 1024).await;
    assert_eq!(
        out.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"BAR BAR BAR"
    );
}

#[tokio::test]
async fn sub_filter_rewrites_validators_in_the_header_filter_like_nginx() {
    let reply = edited("foo", "BAR", true, &["text/html"]);
    let matched = rendered(with_validators(page(b"foo", "text/html")), &reply, 1024).await;
    assert!(matched.headers().get(header::ETAG).is_none());
    assert!(matched.headers().get(header::LAST_MODIFIED).is_none());
    assert_eq!(
        matched
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"BAR"
    );

    // nginx очищает валидаторы в header filter ещё до прохода по телу:
    // отсутствие совпадения при off их не возвращает.
    let missed = rendered(with_validators(page(b"zzz", "text/html")), &reply, 1024).await;
    assert!(missed.headers().get(header::ETAG).is_none());
    assert!(missed.headers().get(header::LAST_MODIFIED).is_none());
    assert_eq!(
        missed
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"zzz"
    );

    let mut on = edited("foo", "BAR", true, &["text/html"]);
    on.body.sub_last_modified = true;
    let matched_on = rendered(with_validators(page(b"foo", "text/html")), &on, 1024).await;
    assert_eq!(
        matched_on.headers().get(header::ETAG).unwrap(),
        "W/\"strong\""
    );
    assert_eq!(
        matched_on.headers().get(header::LAST_MODIFIED).unwrap(),
        "Wed, 21 Oct 2015 07:28:00 GMT"
    );
    assert_eq!(
        matched_on
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"BAR"
    );
    let missed_on = rendered(with_validators(page(b"zzz", "text/html")), &on, 1024).await;
    assert_eq!(
        missed_on.headers().get(header::ETAG).unwrap(),
        "W/\"strong\""
    );
    assert_eq!(
        missed_on.headers().get(header::LAST_MODIFIED).unwrap(),
        "Wed, 21 Oct 2015 07:28:00 GMT"
    );

    let mut weak = with_validators(page(b"foo", "text/html"));
    weak.headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("W/\"weak\""));
    let weak = rendered(weak, &on, 1024).await;
    assert_eq!(weak.headers().get(header::ETAG).unwrap(), "W/\"weak\"");
    assert!(weak.headers().get(header::LAST_MODIFIED).is_some());

    // ngx_http_weak_etag удаляет ETag, который не начинается с кавычки.
    let mut unquoted = with_validators(page(b"foo", "text/html"));
    unquoted
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("unquoted"));
    let unquoted = rendered(unquoted, &on, 1024).await;
    assert!(unquoted.headers().get(header::ETAG).is_none());
    assert!(unquoted.headers().get(header::LAST_MODIFIED).is_some());

    // Другой MIME-тип и пустое тело — фильтр не включается вообще.
    let mut other = edited("foo", "BAR", true, &["text/plain"]);
    other.body.sub_last_modified = false;
    let css = rendered(with_validators(page(b"foo", "text/css")), &other, 1024).await;
    assert_eq!(css.headers().get(header::ETAG).unwrap(), "\"strong\"");
    assert!(css.headers().get(header::LAST_MODIFIED).is_some());
    assert_eq!(
        css.into_body().collect().await.unwrap().to_bytes().as_ref(),
        b"foo"
    );
    let empty = rendered(with_validators(page(b"", "text/html")), &reply, 1024).await;
    assert_eq!(empty.headers().get(header::ETAG).unwrap(), "\"strong\"");
    assert!(empty.headers().get(header::LAST_MODIFIED).is_some());
}

#[tokio::test]
async fn ssi_last_modified_keeps_or_strips_validators_like_nginx() {
    let mut reply = Reply::default();
    reply.body.ssi = true;
    let stripped = rendered(with_validators(page(b"PAGE", "text/html")), &reply, 1024).await;
    assert!(stripped.headers().get(header::ETAG).is_none());
    assert!(stripped.headers().get(header::LAST_MODIFIED).is_none());
    assert_eq!(
        stripped
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"PAGE"
    );

    reply.body.ssi_last_modified = true;
    let kept = rendered(with_validators(page(b"PAGE", "text/html")), &reply, 1024).await;
    assert_eq!(kept.headers().get(header::ETAG).unwrap(), "W/\"strong\"");
    assert_eq!(
        kept.headers().get(header::LAST_MODIFIED).unwrap(),
        "Wed, 21 Oct 2015 07:28:00 GMT"
    );

    // SSI не включался: чужой MIME и выключенный фильтр оставляют валидаторы.
    reply.body.ssi_last_modified = false;
    let css = rendered(with_validators(page(b"PAGE", "text/css")), &reply, 1024).await;
    assert_eq!(css.headers().get(header::ETAG).unwrap(), "\"strong\"");
    assert!(css.headers().get(header::LAST_MODIFIED).is_some());

    let mut off = Reply::default();
    off.body.ssi = false;
    let untouched = rendered(with_validators(page(b"PAGE", "text/html")), &off, 1024).await;
    assert_eq!(untouched.headers().get(header::ETAG).unwrap(), "\"strong\"");
    assert!(untouched.headers().get(header::LAST_MODIFIED).is_some());
}

#[tokio::test]
async fn sub_filter_types_wildcard_matches_any_nonempty_type_only() {
    let reply = edited("foo", "BAR", false, &["*"]);
    let binary = rendered(
        with_validators(page(b"foo foo", "application/octet-stream")),
        &reply,
        1024,
    )
    .await;
    assert!(binary.headers().get(header::ETAG).is_none());
    assert!(binary.headers().get(header::LAST_MODIFIED).is_none());
    assert_eq!(
        binary
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"BAR BAR"
    );
    let mut missing = with_validators(page(b"foo", "text/html"));
    missing.headers_mut().remove(header::CONTENT_TYPE);
    let missing = rendered(missing, &reply, 1024).await;
    assert_eq!(missing.headers().get(header::ETAG).unwrap(), "\"strong\"");
    assert!(missing.headers().get(header::LAST_MODIFIED).is_some());
    assert_eq!(
        missing
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .as_ref(),
        b"foo"
    );
}

#[tokio::test]
async fn charset_utf8_sets_the_parameter_on_text() {
    let mut reply = Reply::default();
    reply.body.charset_utf8 = true;
    let plain = rendered(page(b"hi", "text/plain"), &reply, 1024).await;
    let value = plain
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(value, "text/plain; charset=utf-8");
    let already = rendered(page(b"hi", "text/html; charset=koi8-r"), &reply, 1024).await;
    let value = already
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(value, "text/html; charset=koi8-r");
    let binary = rendered(page(b"hi", "application/octet-stream"), &reply, 1024).await;
    let value = binary
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert_eq!(value, "application/octet-stream");
}

#[tokio::test]
async fn body_over_the_limit_is_not_buffered() {
    let hits = Arc::new(AtomicUsize::new(0));
    let probe = Probe {
        hits: Arc::clone(&hits),
        chunk: Some(Bytes::from_static(b"foo foo")),
    };
    let mut response = Response::new(probe.boxed());
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/html"),
    );
    response.headers_mut().insert(
        header::CONTENT_LENGTH,
        header::HeaderValue::from_static("9000"),
    );
    let reply = edited("foo", "BAR", true, &["text/html"]);
    let headers = response.headers().clone();
    let response = polish(response, &meta(&headers), &reply, 1024).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), b"foo foo");
}

struct Probe {
    hits: Arc<AtomicUsize>,
    chunk: Option<Bytes>,
}

impl Body for Probe {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        this.hits.fetch_add(1, Ordering::SeqCst);
        match this.chunk.take() {
            Some(data) => std::task::Poll::Ready(Some(Ok(Frame::data(data)))),
            None => std::task::Poll::Ready(None),
        }
    }
}

fn slash(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn load_location(
    dir: &std::path::Path,
    directive: &str,
) -> Result<crate::config::Config, crate::config::ConfigError> {
    let www = dir.join("www");
    std::fs::create_dir_all(&www).unwrap();
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 8; }}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\nlocation / {{\n{directive}\n}}\n}}\n}}\n"
    );
    let path = dir.join("nginx.conf");
    std::fs::write(&path, conf).unwrap();
    crate::config::load(&path)
}

#[test]
fn unsupported_charsets_and_other_body_directives_do_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        // UTF-16 не принимаем: для HTTP-тела/перекодировки он не подходит.
        ("charset utf-16;", "charset"),
        ("charset no-such-charset;", "charset"),
        ("source_charset no-such-charset;", "source_charset"),
        ("source_charset off;", "source_charset"),
        ("charset_map koi8-r utf-8;", "charset_map"),
        ("sub_filter a $nope;", "$nope"),
        ("add_before_body http://127.0.0.1/a;", "локальный URI"),
        ("add_before_body /$no_such_var;", "ещё не принимается"),
    ];
    for (directive, needle) in cases {
        let err = load_location(dir.path(), directive)
            .unwrap_err()
            .to_string();
        assert!(err.contains(needle), "{directive} -> {err}");
        assert!(
            err.contains("есть в nginx, у нас пока нет")
                || err.contains("ещё не принимается")
                || err.contains("локальный URI")
                || err.contains("не поддерживается")
                || err.contains("нужен блок"),
            "{directive} -> {err}"
        );
    }
}

#[test]
fn add_before_body_cannot_read_outside_the_root() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("secret.txt"), b"SECRET").unwrap();
    for directive in [
        "add_before_body /../secret.txt;",
        "add_before_body /%2e%2e/secret.txt;",
    ] {
        let err = load_location(dir.path(), directive)
            .unwrap_err()
            .to_string();
        assert!(err.contains("add_before_body"), "{err}");
        assert!(err.contains("путь вне каталога"), "{err}");
        assert!(!err.contains("SECRET"), "{err}");
    }
}

#[tokio::test]
async fn body_filters_on_a_live_server() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    for name in ["once", "all", "big", "add", "miss", "ssi", "var"] {
        std::fs::create_dir_all(www.join(name)).unwrap();
    }
    std::fs::write(www.join("once/page.html"), b"foo foo").unwrap();
    std::fs::write(www.join("all/page.html"), b"foo foo").unwrap();
    let mut big = b"foo foo".to_vec();
    big.extend(std::iter::repeat_n(b'x', 5000));
    std::fs::write(www.join("big/page.html"), &big).unwrap();
    std::fs::write(www.join("add/page.html"), b"PAGE").unwrap();
    std::fs::write(www.join("add/head.txt"), b"HEAD").unwrap();
    std::fs::write(www.join("add/tail.txt"), b"TAIL").unwrap();
    std::fs::write(www.join("miss/page.html"), b"PAGE").unwrap();
    std::fs::write(www.join("ssi/piece.html"), b"PIECE").unwrap();
    std::fs::write(dir.path().join("secret.txt"), b"SECRET").unwrap();
    let marker = dir.path().join("ran.txt");
    let page = format!(
        "S<!--# include file=\"piece.html\" --><!--# include file=\"../secret.txt\" --><!--# include file=\"%2e%2e/secret.txt\" --><!--# include virtual=\"/ssi/piece.html\" --><!--# include virtual=\"/%2e%2e/secret.txt\" --><!--# exec cmd=\"cmd /c echo pwned> {}\" --><!--# echo var=\"LEAK\" -->E",
        slash(&marker)
    );
    assert!(page.len() < 4096, "{}", page.len());
    std::fs::write(www.join("ssi/page.html"), &page).unwrap();
    std::fs::write(www.join("var/page.html"), b"foo foo").unwrap();
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4096;\ncharset utf-8;\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\nlocation /once/ {{ sub_filter foo BAR; sub_filter_once on; sub_filter_last_modified off; }}\nlocation /all/ {{ sub_filter foo BAR; sub_filter_once off; }}\nlocation /big/ {{ sub_filter foo BAR; }}\nlocation /add/ {{ add_before_body /add/head.txt; add_after_body /add/tail.txt; }}\nlocation /miss/ {{ add_before_body /miss/nope.txt; }}\nlocation /ssi/ {{ ssi on; }}\nlocation /var/ {{ sub_filter foo $uri; }}\n}}\n}}\n"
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
    let stop = Stop(shutdown);
    let once = ask(addr, "/once/page.html").await;
    let all = ask(addr, "/all/page.html").await;
    let big = ask(addr, "/big/page.html").await;
    let added = ask(addr, "/add/page.html").await;
    let missing = ask(addr, "/miss/page.html").await;
    let ssi = ask(addr, "/ssi/page.html").await;
    let var_page = ask(addr, "/var/page.html").await;
    stop.0.cancel();
    task.await.unwrap();
    assert_eq!(part(&once), "BAR foo");
    assert_eq!(part(&all), "BAR BAR");
    assert!(part(&big).contains("foo foo"), "{big}");
    assert!(!part(&big).contains("BAR"), "{big}");
    assert_eq!(part(&added), "HEADPAGETAIL");
    assert_eq!(part(&missing), "PAGE");
    let ssi_body = part(&ssi);
    assert_eq!(ssi_body, "SPIECEPIECEE", "{ssi}");
    assert!(!ssi_body.contains("SECRET"), "{ssi}");
    assert!(!ssi_body.contains("LEAK"), "{ssi}");
    assert!(!ssi_body.contains("exec"), "{ssi}");
    assert!(!ssi_body.contains("pwned"), "{ssi}");
    assert!(!marker.exists());
    assert_eq!(part(&var_page), "/var/page.html foo");
    assert!(once.contains("charset=utf-8"), "{once}");
}

#[tokio::test]
async fn ssi_and_addition_types_filter_real_responses_by_mime() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("piece.html"), b"PIECE").unwrap();
    std::fs::write(www.join("head.txt"), b"HEAD").unwrap();
    std::fs::write(www.join("tail.txt"), b"TAIL").unwrap();
    let ssi_page = b"A<!--# include virtual=\"/piece.html\" -->B";
    let add_page = b"PAGE";
    let scenarios = [
        "ssi-default",
        "ssi-plain",
        "ssi-star",
        "add-default",
        "add-plain",
        "add-star",
    ];
    for scenario in scenarios {
        let scenario_dir = www.join(scenario);
        std::fs::create_dir_all(&scenario_dir).unwrap();
        for ext in ["html", "txt", "json", "bin"] {
            let bytes: &[u8] = if scenario.starts_with("ssi-") {
                ssi_page
            } else {
                add_page
            };
            std::fs::write(scenario_dir.join(format!("page.{ext}")), bytes).unwrap();
        }
    }
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 64; }}\nhttp {{\n\
server {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\n\
location /ssi-default/ {{ ssi on; }}\n\
location /ssi-plain/ {{ ssi on; ssi_types text/plain application/json; }}\n\
location /ssi-star/ {{ ssi on; ssi_types *; }}\n\
location /add-default/ {{ add_before_body /head.txt; add_after_body /tail.txt; }}\n\
location /add-plain/ {{ add_before_body /head.txt; add_after_body /tail.txt; addition_types text/plain application/json; }}\n\
location /add-star/ {{ add_before_body /head.txt; add_after_body /tail.txt; addition_types *; }}\n\
}}\n}}\n"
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
    let stop = Stop(shutdown);
    let ssi_raw = "A<!--# include virtual=\"/piece.html\" -->B";
    let processed = "APIECEB";
    let ssi_cases: [(&str, &[&str], &[&str]); 3] = [
        ("ssi-default", &["html"], &["txt", "json", "bin"]),
        ("ssi-plain", &["html", "txt", "json"], &["bin"]),
        ("ssi-star", &["html", "txt", "json", "bin"], &[]),
    ];
    for (scenario, filtered, untouched) in ssi_cases {
        for ext in filtered {
            let response = ask(addr, &format!("/{scenario}/page.{ext}")).await;
            assert_eq!(part(&response), processed, "{scenario} {ext}: {response}");
        }
        for ext in untouched {
            let response = ask(addr, &format!("/{scenario}/page.{ext}")).await;
            assert_eq!(part(&response), ssi_raw, "{scenario} {ext}: {response}");
        }
    }
    let added = "HEADPAGETAIL";
    let add_cases: [(&str, &[&str], &[&str]); 3] = [
        ("add-default", &["html"], &["txt", "json", "bin"]),
        ("add-plain", &["html", "txt", "json"], &["bin"]),
        ("add-star", &["html", "txt", "json", "bin"], &[]),
    ];
    for (scenario, filtered, untouched) in add_cases {
        for ext in filtered {
            let response = ask(addr, &format!("/{scenario}/page.{ext}")).await;
            assert_eq!(part(&response), added, "{scenario} {ext}: {response}");
        }
        for ext in untouched {
            let response = ask(addr, &format!("/{scenario}/page.{ext}")).await;
            assert_eq!(part(&response), "PAGE", "{scenario} {ext}: {response}");
        }
    }
    stop.0.cancel();
    task.await.unwrap();
}

fn padded_ssi_virtual(total: usize) -> String {
    // "/piece.html" — 11 байт; лишние "/" и "./" не меняют итоговый путь
    // (join_inside пропускает пустые и "." компоненты), но увеличивают длину
    // значения параметра ровно до total.
    assert!(total >= 11);
    let extra_slash = (total - 11) % 2;
    let dot_segments = (total - 11 - extra_slash) / 2;
    format!(
        "/{}{}piece.html",
        "/".repeat(extra_slash),
        "./".repeat(dot_segments)
    )
}

#[tokio::test]
async fn ssi_value_length_limits_parameter_values_without_truncating() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    for name in ["len", "def"] {
        std::fs::create_dir_all(www.join(name)).unwrap();
    }
    std::fs::write(www.join("piece.html"), b"PIECE").unwrap();
    let page = |accepted: usize, rejected: usize| {
        format!(
            "[<!--# include virtual=\"{}\" -->|<!--# include virtual=\"{}\" -->]",
            padded_ssi_virtual(accepted),
            padded_ssi_virtual(rejected)
        )
    };
    // Явный лимит 20: значение ровно 20 байт исполняется, 21 — ошибка разбора
    // всей команды (include не вставляется; обрезки значения нет).
    std::fs::write(www.join("len/index.html"), page(20, 21)).unwrap();
    // По умолчанию действует 255 из ngx_http_ssi_merge_loc_conf (docs: 256).
    std::fs::write(www.join("def/index.html"), page(255, 256)).unwrap();
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\n\
location /len/ {{ ssi on; ssi_value_length 20; }}\n\
location /def/ {{ ssi on; }}\n\
}}\n}}\n"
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
    let stop = Stop(shutdown);
    let explicit = ask(addr, "/len/index.html").await;
    assert_eq!(part(&explicit), "[PIECE|]", "{explicit}");
    assert!(!part(&explicit).contains("<!--#"), "{explicit}");
    let default = ask(addr, "/def/index.html").await;
    assert_eq!(part(&default), "[PIECE|]", "{default}");
    stop.0.cancel();
    task.await.unwrap();
}

struct Stop(tokio_util::sync::CancellationToken);

async fn ask(addr: std::net::SocketAddr, path: &str) -> String {
    ask_with(addr, path, &[]).await
}

async fn ask_with(addr: std::net::SocketAddr, path: &str, extra: &[(&str, &str)]) -> String {
    use tokio::io::AsyncWriteExt;
    let mut socket = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n");
    for (name, value) in extra {
        request.push_str(name);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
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

fn part(response: &str) -> &str {
    response
        .split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("")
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

#[tokio::test]
async fn sub_filter_variables_expand_per_request_from_args_and_map() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(www.join("empty")).unwrap();
    std::fs::write(www.join("index.html"), b"foo FOO food").unwrap();
    std::fs::write(www.join("empty/page.html"), b"foo foo").unwrap();
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nmap $arg_to $target {{ default default; bar MAPPED; }}\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\nlocation / {{ sub_filter $arg_from $target; sub_filter_once off; sub_filter_last_modified on; }}\nlocation /empty/ {{ sub_filter $arg_unset X; sub_filter_once off; sub_filter_last_modified on; }}\n}}\n}}\n"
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
    let stop = Stop(shutdown);

    // Раскрытый шаблон поиска тоже приводится к нижнему регистру, как в
    // dynamic branch nginx; замена берётся из map и раскрывается на запрос.
    let first = ask(addr, "/?from=FOO&to=bar").await;
    assert!(first.starts_with("HTTP/1.1 200"), "{first}");
    assert_eq!(part(&first), "MAPPED MAPPED MAPPEDd");
    let lower = first.to_ascii_lowercase();
    assert!(lower.contains("etag: w/\""), "{lower}");
    assert!(lower.contains("last-modified:"), "{lower}");

    let second = ask(addr, "/?from=foo&to=nothing").await;
    assert!(second.starts_with("HTTP/1.1 200"), "{second}");
    assert_eq!(part(&second), "default default defaultd");

    // Переменная поиска раскрылась в пустую строку: nginx пропускает такую
    // пару целиком, тело остаётся исходным.
    let missing = ask(addr, "/").await;
    assert!(missing.starts_with("HTTP/1.1 200"), "{missing}");
    assert_eq!(part(&missing), "foo FOO food");

    let unset = ask(addr, "/empty/page.html").await;
    assert_eq!(part(&unset), "foo foo");
    assert!(unset.to_ascii_lowercase().contains("etag: w/\""));

    stop.0.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn sub_filter_last_modified_and_conditionals_on_a_live_server() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    for name in ["strip", "keep", "plain", "all"] {
        std::fs::create_dir_all(www.join(name)).unwrap();
        std::fs::write(www.join(name).join("page.html"), b"foo foo").unwrap();
    }
    let root = slash(&www);
    let conf = format!(
        "events {{ worker_connections 64; }}\nhttp {{\nserver {{\nlisten 127.0.0.1:0;\nroot \"{root}\";\nlocation /strip/ {{ sub_filter foo BAR; }}\nlocation /keep/ {{ sub_filter foo BAR; sub_filter_last_modified on; }}\nlocation /plain/ {{ }}\nlocation /all/ {{ sub_filter foo BAR; sub_filter_once off; sub_filter_last_modified on; }}\n}}\n}}\n"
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
    let stop = Stop(shutdown);

    let plain = ask(addr, "/plain/page.html").await;
    assert_eq!(part(&plain), "foo foo");
    let original_etag = response_header(&plain, "etag").expect("etag");
    let original_lm = response_header(&plain, "last-modified").expect("last-modified");
    assert!(original_etag.starts_with('"'), "{original_etag}");

    let strip = ask(addr, "/strip/page.html").await;
    assert!(strip.starts_with("HTTP/1.1 200"), "{strip}");
    assert_eq!(part(&strip), "BAR foo");
    assert!(response_header(&strip, "etag").is_none(), "{strip}");
    assert!(
        response_header(&strip, "last-modified").is_none(),
        "{strip}"
    );

    let keep = ask(addr, "/keep/page.html").await;
    assert!(keep.starts_with("HTTP/1.1 200"), "{keep}");
    assert_eq!(part(&keep), "BAR foo");
    let weak_etag = format!("W/{original_etag}");
    assert_eq!(
        response_header(&keep, "etag").as_deref(),
        Some(weak_etag.as_str())
    );
    assert_eq!(
        response_header(&keep, "last-modified").as_deref(),
        Some(original_lm.as_str())
    );

    let all = ask(addr, "/all/page.html").await;
    assert_eq!(part(&all), "BAR BAR");

    // Условные запросы обрабатываются not_modified-фильтром до sub_filter:
    // 304 сохраняет исходные strong ETag и Last-Modified.
    let inm = ask_with(
        addr,
        "/strip/page.html",
        &[("If-None-Match", original_etag.as_str())],
    )
    .await;
    assert!(inm.starts_with("HTTP/1.1 304"), "{inm}");
    assert_eq!(
        response_header(&inm, "etag").as_deref(),
        Some(original_etag.as_str())
    );
    assert_eq!(
        response_header(&inm, "last-modified").as_deref(),
        Some(original_lm.as_str())
    );
    let weak_inm = ask_with(
        addr,
        "/strip/page.html",
        &[("If-None-Match", weak_etag.as_str())],
    )
    .await;
    assert!(weak_inm.starts_with("HTTP/1.1 304"), "{weak_inm}");
    let ims = ask_with(
        addr,
        "/keep/page.html",
        &[("If-Modified-Since", original_lm.as_str())],
    )
    .await;
    assert!(ims.starts_with("HTTP/1.1 304"), "{ims}");
    assert_eq!(
        response_header(&ims, "etag").as_deref(),
        Some(original_etag.as_str())
    );
    let mismatch = ask_with(
        addr,
        "/strip/page.html",
        &[("If-None-Match", "\"not-the-etag\"")],
    )
    .await;
    assert!(mismatch.starts_with("HTTP/1.1 200"), "{mismatch}");
    assert_eq!(part(&mismatch), "BAR foo");
    assert!(response_header(&mismatch, "etag").is_none());
    assert!(response_header(&mismatch, "last-modified").is_none());

    stop.0.cancel();
    task.await.unwrap();
}

fn trace_attr<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a trace::AttributeValue> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .map(|attribute| &attribute.value)
}

fn trace_i64(span: &trace::SpanData, key: &str) -> Option<i64> {
    match trace_attr(span, key) {
        Some(trace::AttributeValue::Int(value)) => Some(*value),
        _ => None,
    }
}

fn trace_bool(span: &trace::SpanData, key: &str) -> Option<bool> {
    match trace_attr(span, key) {
        Some(trace::AttributeValue::Bool(value)) => Some(*value),
        _ => None,
    }
}

fn trace_str<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
    match trace_attr(span, key) {
        Some(trace::AttributeValue::Str(value)) => Some(value.as_str()),
        _ => None,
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

#[tokio::test]
async fn gzip_skips_no_content_not_modified_and_partial_content() {
    let body = "gzip status payload ".repeat(20).into_bytes();
    let mut reply = Reply::default();
    reply.gzip.on = true;
    reply.gzip.min_length = 0;
    reply.gzip.vary = true;
    let mut request_headers = HeaderMap::new();
    request_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    for status in [
        StatusCode::NO_CONTENT,
        StatusCode::NOT_MODIFIED,
        StatusCode::PARTIAL_CONTENT,
    ] {
        let mut response = page(&body, "text/html");
        *response.status_mut() = status;
        let response = polish(response, &out_meta, &reply, 1024).await;
        assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
        assert!(response.headers().get(header::VARY).is_none());
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), body.as_slice());
    }
    let response = polish(page(&body, "text/html"), &out_meta, &reply, 1024).await;
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
}

#[tokio::test]
async fn trace_gzip_span_follows_lazy_body_and_counts_bytes() {
    let body = b"hello gzip trace payload hello gzip trace payload".to_vec();
    let mut reply = Reply::default();
    reply.gzip.on = true;
    reply.gzip.min_length = 0;
    reply.gzip.vary = true;
    reply.gzip.level = 6;
    let mut request_headers = HeaderMap::new();
    request_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let response = page(&body, "text/html");
    let (root, capture) = trace::build_test_root("http.request", 501, None, true, 1_000, 16);
    let context = root.context();
    let root_id = context.span_id;
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_ENCODING)
            .and_then(|value| value.to_str().ok()),
        Some("gzip")
    );
    assert!(
        trace_spans(&capture).is_empty(),
        "пачки не экспортируются до завершения root"
    );
    let compressed = response.into_body().collect().await.unwrap().to_bytes();
    assert!(compressed.starts_with(&[0x1f, 0x8b]));
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let gzip = spans.iter().find(|span| span.name == "http.gzip").unwrap();
    assert_eq!(gzip.parent_span_id, Some(root_id));
    assert_eq!(gzip.outcome, "complete");
    assert_eq!(trace_bool(gzip, "gzip.enabled"), Some(true));
    assert_eq!(trace_str(gzip, "gzip.choice"), Some("compress"));
    assert_eq!(trace_str(gzip, "gzip.reason"), Some("accepted"));
    assert_eq!(trace_bool(gzip, "gzip.vary"), Some(true));
    assert_eq!(trace_bool(gzip, "gzip.body_wrapped"), Some(true));
    assert_eq!(trace_i64(gzip, "gzip.level"), Some(6));
    assert_eq!(
        trace_i64(gzip, "gzip.original_len"),
        Some(body.len() as i64)
    );
    assert_eq!(trace_i64(gzip, "gzip.bytes_in"), Some(body.len() as i64));
    assert_eq!(
        trace_i64(gzip, "gzip.bytes_out"),
        Some(compressed.len() as i64)
    );
}

#[tokio::test]
async fn trace_gzip_span_is_aborted_when_lazy_body_is_dropped() {
    let mut reply = Reply::default();
    reply.gzip.on = true;
    reply.gzip.min_length = 0;
    let mut request_headers = HeaderMap::new();
    request_headers.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let response = page(b"body that will never be polled", "text/html");
    let (root, capture) = trace::build_test_root("http.request", 504, None, true, 1_000, 16);
    let context = root.context();
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    drop(response);
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let gzip = spans.iter().find(|span| span.name == "http.gzip").unwrap();
    assert_eq!(gzip.outcome, "aborted");
    assert_eq!(trace_bool(gzip, "gzip.body_wrapped"), Some(true));
    assert_eq!(trace_i64(gzip, "gzip.bytes_in"), Some(0));
    assert_eq!(trace_i64(gzip, "gzip.bytes_out"), Some(0));
}

#[tokio::test]
async fn trace_gzip_span_records_skip_reason() {
    let mut reply = Reply::default();
    reply.gzip.on = true;
    reply.gzip.min_length = 0;
    reply.gzip.vary = true;
    let request_headers = HeaderMap::new();
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let response = page(b"plain body stays as is", "text/html");
    let (root, capture) = trace::build_test_root("http.request", 505, None, true, 1_000, 16);
    let context = root.context();
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), b"plain body stays as is");
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let gzip = spans.iter().find(|span| span.name == "http.gzip").unwrap();
    assert_eq!(gzip.outcome, "complete");
    assert_eq!(trace_str(gzip, "gzip.choice"), Some("skip"));
    assert_eq!(trace_str(gzip, "gzip.reason"), Some("not_accepted"));
    assert_eq!(trace_bool(gzip, "gzip.vary"), Some(true));
    assert_eq!(trace_bool(gzip, "gzip.body_wrapped"), Some(false));
    assert_eq!(trace_i64(gzip, "gzip.bytes_in"), None);
}

#[tokio::test]
async fn trace_body_filter_children_record_counts_without_content() {
    let dir = tempfile::tempdir().unwrap();
    let www = dir.path().join("www");
    std::fs::create_dir_all(&www).unwrap();
    std::fs::write(www.join("head.txt"), b"HEADDATA").unwrap();
    std::fs::write(www.join("tail.txt"), b"TAILDATA").unwrap();
    std::fs::write(www.join("piece.html"), b"PIECECANARY_XYZ").unwrap();
    let config = load_location(
        dir.path(),
        "ssi on;\nadd_before_body /head.txt;\nadd_after_body /tail.txt;\nsub_filter SEARCHCANARY_XYZ REPLACECANARY_XYZ;\n",
    )
    .unwrap();
    let reply = config.sites[0].locations[0].reply.clone();
    let body =
        b"AA SEARCHCANARY_XYZ <!--# include virtual=\"/piece.html\" --><!--# include virtual=\"/missing.html\" --> ZZ"
            .to_vec();
    let response = page(&body, "text/html");
    let request_headers = HeaderMap::new();
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let (root, capture) = trace::build_test_root("http.request", 502, None, true, 1_000, 32);
    let context = root.context();
    let root_id = context.span_id;
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    let out = response.into_body().collect().await.unwrap().to_bytes();
    let out_text = String::from_utf8_lossy(&out);
    assert!(out_text.starts_with("HEADDATA"), "{out_text}");
    assert!(out_text.contains("PIECECANARY_XYZ"), "{out_text}");
    assert!(out_text.contains("REPLACECANARY_XYZ"), "{out_text}");
    assert!(!out_text.contains("SEARCHCANARY_XYZ"), "{out_text}");
    assert!(!out_text.contains("missing.html"), "{out_text}");
    assert!(out_text.ends_with("TAILDATA"), "{out_text}");
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let body_filter = spans
        .iter()
        .find(|span| span.name == "http.body_filter")
        .unwrap();
    assert_eq!(body_filter.parent_span_id, Some(root_id));
    assert_eq!(body_filter.outcome, "complete");
    assert_eq!(trace_bool(body_filter, "want_sub"), Some(true));
    assert_eq!(trace_bool(body_filter, "want_ssi"), Some(true));
    assert_eq!(trace_bool(body_filter, "want_add"), Some(true));
    assert_eq!(trace_bool(body_filter, "want_charset"), Some(false));
    assert_eq!(trace_bool(body_filter, "scan_sub"), Some(true));
    assert_eq!(trace_bool(body_filter, "scan_ssi"), Some(true));
    assert_eq!(trace_bool(body_filter, "head"), Some(false));
    assert_eq!(trace_bool(body_filter, "buffered"), Some(true));
    assert_eq!(
        trace_i64(body_filter, "body_len_in"),
        Some(body.len() as i64)
    );
    assert_eq!(
        trace_i64(body_filter, "body_len_out"),
        Some(out.len() as i64)
    );
    let children: Vec<&trace::SpanData> = spans
        .iter()
        .filter(|span| span.name.starts_with("body."))
        .collect();
    assert_eq!(children.len(), 4);
    for child in &children {
        assert_eq!(child.parent_span_id, Some(body_filter.span_id));
        assert_eq!(child.outcome, "complete");
    }
    let sub = spans
        .iter()
        .find(|span| span.name == "body.sub_filter")
        .unwrap();
    assert_eq!(trace_i64(sub, "occurrences"), Some(1));
    assert_eq!(trace_i64(sub, "replacements"), Some(1));
    assert_eq!(trace_bool(sub, "once"), Some(true));
    assert!(trace_i64(sub, "bytes_out").unwrap() > trace_i64(sub, "bytes_in").unwrap());
    let ssi = spans.iter().find(|span| span.name == "body.ssi").unwrap();
    assert_eq!(trace_i64(ssi, "directives"), Some(2));
    assert_eq!(trace_i64(ssi, "includes"), Some(1));
    assert_eq!(trace_i64(ssi, "misses"), Some(1));
    assert_eq!(trace_i64(ssi, "bytes_in"), Some(body.len() as i64));
    let inserts: Vec<&trace::SpanData> = spans
        .iter()
        .filter(|span| span.name == "body.insert_file")
        .collect();
    assert_eq!(inserts.len(), 2);
    let prefix = inserts
        .iter()
        .find(|span| trace_str(span, "side") == Some("prefix"))
        .unwrap();
    assert_eq!(trace_bool(prefix, "found"), Some(true));
    assert_eq!(trace_i64(prefix, "bytes"), Some(8));
    let suffix = inserts
        .iter()
        .find(|span| trace_str(span, "side") == Some("suffix"))
        .unwrap();
    assert_eq!(trace_bool(suffix, "found"), Some(true));
    assert_eq!(trace_i64(suffix, "bytes"), Some(8));
    let dumped = format!("{spans:?}");
    for needle in [
        "SEARCHCANARY_XYZ",
        "REPLACECANARY_XYZ",
        "PIECECANARY_XYZ",
        "head.txt",
        "tail.txt",
        "piece.html",
        "missing.html",
    ] {
        assert!(
            !dumped.contains(needle),
            "атрибуты спанов утекли {needle}: {dumped}"
        );
    }
    assert!(!dumped.contains(&slash(&www)), "{dumped}");
}

#[tokio::test]
async fn trace_insert_file_records_miss() {
    let dir = tempfile::tempdir().unwrap();
    let config = load_location(dir.path(), "add_before_body /missing.txt;\n").unwrap();
    let reply = config.sites[0].locations[0].reply.clone();
    let body = b"PAGE".to_vec();
    let response = page(&body, "text/html");
    let request_headers = HeaderMap::new();
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let (root, capture) = trace::build_test_root("http.request", 506, None, true, 1_000, 16);
    let context = root.context();
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    let out = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(out.as_ref(), b"PAGE");
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let body_filter = spans
        .iter()
        .find(|span| span.name == "http.body_filter")
        .unwrap();
    assert_eq!(body_filter.outcome, "complete");
    assert_eq!(trace_bool(body_filter, "want_add"), Some(true));
    assert_eq!(trace_bool(body_filter, "scan_sub"), Some(false));
    assert_eq!(
        trace_i64(body_filter, "body_len_in"),
        Some(body.len() as i64)
    );
    assert_eq!(
        trace_i64(body_filter, "body_len_out"),
        Some(body.len() as i64)
    );
    let insert = spans
        .iter()
        .find(|span| span.name == "body.insert_file")
        .unwrap();
    assert_eq!(insert.parent_span_id, Some(body_filter.span_id));
    assert_eq!(insert.outcome, "complete");
    assert_eq!(trace_str(insert, "side"), Some("prefix"));
    assert_eq!(trace_bool(insert, "found"), Some(false));
    assert_eq!(trace_i64(insert, "bytes"), Some(0));
}

#[tokio::test]
async fn trace_body_filter_records_fail_open_collect_error() {
    struct FailBody;

    impl Body for FailBody {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            std::task::Poll::Ready(Some(Err(std::io::Error::other("CANARY_BODY_ERROR"))))
        }
    }

    let mut response = Response::new(FailBody.boxed());
    response
        .headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    response
        .headers_mut()
        .insert(header::CONTENT_LENGTH, HeaderValue::from_static("10"));
    let reply = edited("foo", "BAR", true, &["text/html"]);
    let request_headers = HeaderMap::new();
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let (root, capture) = trace::build_test_root("http.request", 503, None, true, 1_000, 16);
    let context = root.context();
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    assert_eq!(response.status(), hyper::StatusCode::OK);
    let out = response.into_body().collect().await.unwrap().to_bytes();
    assert!(out.is_empty());
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let body_filter = spans
        .iter()
        .find(|span| span.name == "http.body_filter")
        .unwrap();
    assert_eq!(body_filter.outcome, "error");
    assert_eq!(trace_bool(body_filter, "error"), Some(true));
    assert_eq!(trace_str(body_filter, "error.kind"), Some("body_collect"));
    assert_eq!(trace_i64(body_filter, "body_len_out"), Some(0));
    assert!(spans.iter().all(|span| span.name != "body.sub_filter"));
    let dumped = format!("{spans:?}");
    assert!(!dumped.contains("CANARY_BODY_ERROR"), "{dumped}");
}

#[tokio::test]
async fn trace_body_filter_records_charset_only_span() {
    let mut reply = Reply::default();
    reply.body.charset_utf8 = true;
    let body = b"hi".to_vec();
    let response = page(&body, "text/plain");
    let request_headers = HeaderMap::new();
    let out_meta = OutMeta {
        method: &Method::GET,
        version: Version::HTTP_11,
        headers: &request_headers,
        proxied: false,
    };
    let (root, capture) = trace::build_test_root("http.request", 507, None, true, 1_000, 16);
    let context = root.context();
    let root_id = context.span_id;
    let response = trace::in_context(context, async move {
        polish(response, &out_meta, &reply, 1024).await
    })
    .await;
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    let out = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(out.as_ref(), b"hi");
    root.finish_with("complete");
    let spans = trace_spans(&capture);
    let body_filter = spans
        .iter()
        .find(|span| span.name == "http.body_filter")
        .unwrap();
    assert_eq!(body_filter.parent_span_id, Some(root_id));
    assert_eq!(body_filter.outcome, "complete");
    assert_eq!(trace_bool(body_filter, "want_charset"), Some(true));
    assert_eq!(trace_bool(body_filter, "want_sub"), Some(false));
    assert_eq!(trace_bool(body_filter, "want_ssi"), Some(false));
    assert_eq!(trace_bool(body_filter, "want_add"), Some(false));
    assert_eq!(trace_bool(body_filter, "scan_sub"), Some(false));
    assert_eq!(trace_bool(body_filter, "scan_ssi"), Some(false));
    assert_eq!(trace_bool(body_filter, "buffered"), Some(false));
    assert_eq!(trace_i64(body_filter, "body_len_in"), Some(2));
    assert_eq!(trace_i64(body_filter, "body_len_out"), Some(2));
    assert!(spans.iter().all(|span| !span.name.starts_with("body.")));
}

fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

fn gunzip_reply() -> Reply {
    let mut reply = Reply::default();
    reply.gzip.gunzip = true;
    reply
}

fn encoded_page(status: StatusCode, body: &[u8]) -> Response<RespBody> {
    let mut response = page(body, "text/plain; charset=utf-8");
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    headers.insert(header::ETAG, HeaderValue::from_static("\"strong\""));
    headers.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    headers.insert("content-md5", HeaderValue::from_static("deadbeef"));
    response
}

struct ChunkedBody {
    chunks: std::collections::VecDeque<Bytes>,
    fail_at: Option<usize>,
    delivered: usize,
}

impl ChunkedBody {
    fn new(chunks: Vec<Bytes>) -> Self {
        Self {
            chunks: chunks.into(),
            fail_at: None,
            delivered: 0,
        }
    }

    fn failing(chunks: Vec<Bytes>, fail_at: usize) -> Self {
        Self {
            chunks: chunks.into(),
            fail_at: Some(fail_at),
            delivered: 0,
        }
    }
}

impl Body for ChunkedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.fail_at.is_some_and(|at| this.delivered >= at) {
            this.fail_at = None;
            return Poll::Ready(Some(Err(std::io::Error::other("boom"))));
        }
        match this.chunks.pop_front() {
            Some(data) => {
                this.delivered += 1;
                Poll::Ready(Some(Ok(Frame::data(data))))
            }
            None => Poll::Ready(None),
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn run_gunzip(
    reply: &Reply,
    method: Method,
    version: Version,
    request_headers: HeaderMap,
    proxied: bool,
    status: StatusCode,
    compressed: &[u8],
    max_body: u64,
) -> (StatusCode, HeaderMap, Bytes) {
    let response = encoded_page(status, compressed);
    let out_meta = OutMeta {
        method: &method,
        version,
        headers: &request_headers,
        proxied,
    };
    let response = polish(response, &out_meta, reply, max_body).await;
    let (parts, body) = response.into_parts();
    let bytes = body.collect().await.unwrap().to_bytes();
    (parts.status, parts.headers, bytes)
}

#[allow(clippy::too_many_arguments)]
async fn expect_gunzip(
    reply: &Reply,
    method: Method,
    version: Version,
    request_headers: HeaderMap,
    proxied: bool,
    compressed: &[u8],
    plain: &[u8],
    decoded: bool,
) {
    let (status, headers, body) = run_gunzip(
        reply,
        method,
        version,
        request_headers,
        proxied,
        StatusCode::OK,
        compressed,
        4096,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{headers:?}");
    let want_len = if decoded {
        plain.len()
    } else {
        compressed.len()
    }
    .to_string();
    assert_eq!(
        headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some(want_len.as_str()),
        "{headers:?}"
    );
    if decoded {
        assert!(
            headers.get(header::CONTENT_ENCODING).is_none(),
            "{headers:?}"
        );
        assert_eq!(body.as_ref(), plain);
    } else {
        assert_eq!(
            headers
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some("gzip"),
            "{headers:?}"
        );
        assert_eq!(body.as_ref(), compressed);
    }
}

#[test]
fn expires_header_math_matches_nginx() {
    let now = 1_700_000_000;
    assert_eq!(http_date(now), "Tue, 14 Nov 2023 22:13:20 GMT");
    assert_eq!(http_date(0), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(-10), "Thu, 01 Jan 1970 00:00:00 GMT");
    assert_eq!(http_date(HTTP_DATE_MAX), "Fri, 31 Dec 9999 23:59:59 GMT");
    assert_eq!(parse_http_date("Tue, 14 Nov 2023 22:13:20 GMT"), Some(now));
    assert_eq!(
        parse_http_date("Tuesday, 14-Nov-23 22:13:20 GMT"),
        Some(now)
    );
    assert_eq!(parse_http_date("Tue Nov 14 22:13:20 2023"), Some(now));
    assert_eq!(parse_http_date("Tue, 31 Feb 2023 22:13:20 GMT"), None);
    assert_eq!(parse_http_date("not a date"), None);

    assert_eq!(
        expires_headers(Expires::Epoch, now, None, 0),
        Some((EXPIRES_EPOCH.to_string(), "no-cache".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Max, now, None, 0),
        Some((EXPIRES_MAX.to_string(), MAX_AGE_TEN_YEARS.to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Access(3_600), now, None, 0),
        Some((
            "Tue, 14 Nov 2023 23:13:20 GMT".to_string(),
            "max-age=3600".to_string()
        ))
    );
    assert_eq!(
        expires_headers(Expires::Access(-3_600), now, None, 0),
        Some((
            "Tue, 14 Nov 2023 21:13:20 GMT".to_string(),
            "no-cache".to_string()
        ))
    );
    assert_eq!(
        expires_headers(Expires::Access(0), now, None, 0),
        Some((http_date(now), "max-age=0".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Modified(0), now, Some(now - 10_000), 0),
        Some((http_date(now), "max-age=0".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Modified(86_400), now, Some(now - 3_600), 0),
        Some((http_date(now + 82_800), "max-age=82800".to_string()))
    );
    // nginx: без Last-Modified modified считается от текущего времени.
    assert_eq!(
        expires_headers(Expires::Modified(86_400), now, None, 0),
        Some((http_date(now + 86_400), "max-age=86400".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Modified(3_600), now, Some(now - 7_200), 0),
        Some((http_date(now - 3_600), "no-cache".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Daily(55_800), now, None, 3_600),
        Some((http_date(now + 52_200), "max-age=52200".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Daily(0), now, None, 0),
        Some((http_date(now + 86_400), "max-age=86400".to_string()))
    );
    assert_eq!(
        expires_headers(Expires::Daily(86_400), now, None, 1),
        Some((http_date(now + 86_399), "max-age=86399".to_string()))
    );
    assert_eq!(expires_headers(Expires::Off, now, None, 0), None);
}

#[tokio::test]
async fn expires_uses_safe_statuses_and_replaces_existing_headers() {
    let cache_values = |response: &Response<RespBody>| -> Vec<String> {
        response
            .headers()
            .get_all(header::CACHE_CONTROL)
            .iter()
            .map(|value| value.to_str().unwrap().to_string())
            .collect()
    };
    for status in [200u16, 201, 204, 206, 301, 302, 303, 304, 307, 308] {
        let mut response = Response::new(full_body(Vec::new()));
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response
            .headers_mut()
            .insert(header::EXPIRES, HeaderValue::from_static("old"));
        response
            .headers_mut()
            .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
        response.headers_mut().append(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=99"),
        );
        let response = apply_expires(response, Expires::Max);
        let expires: Vec<&str> = response
            .headers()
            .get_all(header::EXPIRES)
            .iter()
            .map(|value| value.to_str().unwrap())
            .collect();
        assert_eq!(expires, vec![EXPIRES_MAX], "status {status}");
        assert_eq!(
            cache_values(&response),
            vec![MAX_AGE_TEN_YEARS.to_string()],
            "status {status}"
        );
    }
    for status in [400u16, 403, 404, 418, 499, 500, 501, 503] {
        let mut response = Response::new(full_body(Vec::new()));
        *response.status_mut() = StatusCode::from_u16(status).unwrap();
        response
            .headers_mut()
            .insert(header::EXPIRES, HeaderValue::from_static("old"));
        response
            .headers_mut()
            .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
        response.headers_mut().append(
            header::CACHE_CONTROL,
            HeaderValue::from_static("max-age=99"),
        );
        let response = apply_expires(response, Expires::Epoch);
        assert_eq!(
            response
                .headers()
                .get(header::EXPIRES)
                .and_then(|value| value.to_str().ok()),
            Some("old"),
            "status {status}"
        );
        assert_eq!(
            cache_values(&response),
            vec!["public".to_string(), "max-age=99".to_string()],
            "status {status}"
        );
    }
    let mut response = Response::new(full_body(Vec::new()));
    response
        .headers_mut()
        .append(header::CACHE_CONTROL, HeaderValue::from_static("public"));
    let response = apply_expires(response, Expires::Off);
    assert_eq!(cache_values(&response), vec!["public".to_string()]);
    assert!(response.headers().get(header::EXPIRES).is_none());

    let mut reply = Reply {
        expires: Expires::Max,
        ..Reply::default()
    };
    reply.headers.push(AddHeader {
        name: "Cache-Control".to_string(),
        value: crate::vars::Template::literal("private"),
        always: false,
    });
    let response = rendered(page(b"ok", "text/plain"), &reply, 1024).await;
    assert_eq!(
        cache_values(&response),
        vec![MAX_AGE_TEN_YEARS.to_string(), "private".to_string()]
    );
}

#[tokio::test]
async fn expires_modified_uses_last_modified_or_falls_back_to_now() {
    let now = time::OffsetDateTime::now_utc().unix_timestamp();
    let old = now - 10_000;
    let mut response = page(b"", "text/plain");
    response.headers_mut().insert(
        header::LAST_MODIFIED,
        HeaderValue::from_str(&http_date(old)).unwrap(),
    );
    let response = apply_expires(response, Expires::Modified(3_600));
    assert_eq!(
        response
            .headers()
            .get(header::EXPIRES)
            .and_then(|value| value.to_str().ok()),
        Some(http_date(old + 3_600).as_str())
    );
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("no-cache")
    );

    let mut response = page(b"", "text/plain");
    response.headers_mut().insert(
        header::LAST_MODIFIED,
        HeaderValue::from_str(&http_date(now - 3_600)).unwrap(),
    );
    let response = apply_expires(response, Expires::Modified(86_400));
    assert_eq!(
        response
            .headers()
            .get(header::EXPIRES)
            .and_then(|value| value.to_str().ok()),
        Some(http_date(now + 82_800).as_str())
    );
    let max_age: i64 = response
        .headers()
        .get(header::CACHE_CONTROL)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.strip_prefix("max-age="))
        .and_then(|value| value.parse().ok())
        .unwrap();
    assert!((max_age - 82_800).abs() <= 1, "{max_age}");

    // Без Last-Modified modified считается от now.
    let response = apply_expires(page(b"", "text/plain"), Expires::Modified(3_600));
    let expires = response
        .headers()
        .get(header::EXPIRES)
        .and_then(|value| value.to_str().ok())
        .and_then(parse_http_date)
        .unwrap();
    assert!((expires - (now + 3_600)).abs() <= 1, "{expires} vs {now}");
    assert_eq!(
        response
            .headers()
            .get(header::CACHE_CONTROL)
            .and_then(|value| value.to_str().ok()),
        Some("max-age=3600")
    );
}

#[tokio::test]
async fn gunzip_decodes_and_rewrites_entity_headers() {
    let plain = b"hello gunzip, this is plain text; hello gunzip".to_vec();
    let compressed = gzip_bytes(&plain);
    let reply = gunzip_reply();
    let (status, headers, body) = run_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        HeaderMap::new(),
        false,
        StatusCode::OK,
        &compressed,
        1024,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert!(headers.get(header::CONTENT_ENCODING).is_none());
    assert_eq!(
        headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some(plain.len().to_string().as_str())
    );
    assert_eq!(
        headers
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("W/\"strong\"")
    );
    assert!(headers.get(header::ACCEPT_RANGES).is_none());
    assert_eq!(
        headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok()),
        Some("text/plain; charset=utf-8")
    );
    // Как в nginx: Content-MD5 не трогаем.
    assert_eq!(
        headers
            .get("content-md5")
            .and_then(|value| value.to_str().ok()),
        Some("deadbeef")
    );
    assert_eq!(body.as_ref(), plain.as_slice());

    let mut response = encoded_page(StatusCode::OK, &compressed);
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("W/\"weak\""));
    let request = HeaderMap::new();
    let response = polish(response, &meta(&request), &reply, 1024).await;
    assert_eq!(
        response
            .headers()
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("W/\"weak\"")
    );
}

#[tokio::test]
async fn gunzip_runs_only_when_client_is_not_gzip_ok() {
    let plain = b"client capability payload; client capability payload".to_vec();
    let compressed = gzip_bytes(&plain);
    let mut gzip_accept = HeaderMap::new();
    gzip_accept.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let mut refused = HeaderMap::new();
    refused.insert(
        header::ACCEPT_ENCODING,
        HeaderValue::from_static("gzip;q=0"),
    );
    let mut bad_agent = HeaderMap::new();
    bad_agent.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    bad_agent.insert(header::USER_AGENT, HeaderValue::from_static("BadBot/1"));

    let reply = gunzip_reply();
    expect_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        HeaderMap::new(),
        false,
        &compressed,
        &plain,
        true,
    )
    .await;
    expect_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        gzip_accept.clone(),
        false,
        &compressed,
        &plain,
        false,
    )
    .await;
    expect_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        refused,
        false,
        &compressed,
        &plain,
        true,
    )
    .await;
    expect_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_10,
        gzip_accept.clone(),
        false,
        &compressed,
        &plain,
        true,
    )
    .await;

    let mut old_gzip = gunzip_reply();
    old_gzip.gzip.http_version = 10;
    expect_gunzip(
        &old_gzip,
        Method::GET,
        Version::HTTP_10,
        gzip_accept.clone(),
        false,
        &compressed,
        &plain,
        false,
    )
    .await;

    // gzip_proxied off (default) не считает проксированный ответ gzip-ok.
    expect_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        gzip_accept.clone(),
        true,
        &compressed,
        &plain,
        true,
    )
    .await;
    let mut proxied = gunzip_reply();
    proxied.gzip.proxied_any = true;
    expect_gunzip(
        &proxied,
        Method::GET,
        Version::HTTP_11,
        gzip_accept.clone(),
        true,
        &compressed,
        &plain,
        false,
    )
    .await;

    let mut disabled = gunzip_reply();
    disabled
        .gzip
        .disable
        .push(regex::Regex::new("BadBot").unwrap());
    expect_gunzip(
        &disabled,
        Method::GET,
        Version::HTTP_11,
        bad_agent,
        false,
        &compressed,
        &plain,
        true,
    )
    .await;

    let mut compress = gunzip_reply();
    compress.gzip.on = true;
    compress.gzip.min_length = 0;
    expect_gunzip(
        &compress,
        Method::GET,
        Version::HTTP_11,
        gzip_accept.clone(),
        false,
        &compressed,
        &plain,
        false,
    )
    .await;

    let mut vary = gunzip_reply();
    vary.gzip.vary = true;
    for request in [gzip_accept.clone(), HeaderMap::new()] {
        let (_, headers, _) = run_gunzip(
            &vary,
            Method::GET,
            Version::HTTP_11,
            request,
            false,
            StatusCode::OK,
            &compressed,
            4096,
        )
        .await;
        let values: Vec<&str> = headers
            .get_all(header::VARY)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .collect();
        assert!(
            values.iter().any(|value| value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("accept-encoding"))),
            "{headers:?}"
        );
    }
}

#[tokio::test]
async fn gunzip_noops_when_disabled_or_content_encoding_is_not_gzip() {
    let plain = b"not to be decoded".to_vec();
    let compressed = gzip_bytes(&plain);
    expect_gunzip(
        &Reply::default(),
        Method::GET,
        Version::HTTP_11,
        HeaderMap::new(),
        false,
        &compressed,
        &plain,
        false,
    )
    .await;

    let reply = gunzip_reply();
    let request = HeaderMap::new();
    for encoding in ["br", "identity", "gzip, br", "x-gzip", "deflate"] {
        let mut response = encoded_page(StatusCode::OK, &compressed);
        response.headers_mut().insert(
            header::CONTENT_ENCODING,
            HeaderValue::from_str(encoding).unwrap(),
        );
        let response = polish(response, &meta(&request), &reply, 4096).await;
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_ENCODING)
                .and_then(|value| value.to_str().ok()),
            Some(encoding)
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), compressed.as_slice(), "encoding {encoding}");
    }

    let mut response = encoded_page(StatusCode::OK, &compressed);
    response
        .headers_mut()
        .append(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let response = polish(response, &meta(&request), &reply, 4096).await;
    assert_eq!(
        response
            .headers()
            .get_all(header::CONTENT_ENCODING)
            .iter()
            .count(),
        2
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), compressed.as_slice());

    let mut upper = encoded_page(StatusCode::OK, &compressed);
    upper
        .headers_mut()
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("GZIP"));
    let response = polish(upper, &meta(&request), &reply, 4096).await;
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), plain.as_slice());
}

#[tokio::test]
async fn gunzip_decodes_chunked_multimember_streams() {
    let first = b"first gzip member; ".repeat(40);
    let second = b"second gzip member; ".repeat(40);
    let mut compressed = gzip_bytes(&first);
    compressed.extend_from_slice(&gzip_bytes(&second));
    let mut plain = first.clone();
    plain.extend_from_slice(&second);

    let mut chunks: Vec<Bytes> = compressed.chunks(5).map(Bytes::copy_from_slice).collect();
    if chunks.len() > 2 {
        chunks.insert(2, Bytes::new());
    }
    let mut response = Response::new(ChunkedBody::new(chunks).boxed());
    response
        .headers_mut()
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::ETAG, HeaderValue::from_static("\"multi\""));
    let request = HeaderMap::new();
    let reply = gunzip_reply();
    let response = polish(response, &meta(&request), &reply, 4096).await;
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
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("W/\"multi\"")
    );
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(bytes.as_ref(), plain.as_slice());
}

#[tokio::test]
async fn gunzip_fails_closed_on_malformed_error_and_bomb() {
    let reply = gunzip_reply();
    let big = vec![b'a'; 2048];
    let compressed_big = gzip_bytes(&big);
    let (status, headers, body) = run_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        HeaderMap::new(),
        false,
        StatusCode::OK,
        &compressed_big,
        1024,
    )
    .await;
    assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(headers.get(header::CONTENT_ENCODING).is_none());
    assert_ne!(body.as_ref(), big.as_slice());

    let exact = vec![b'b'; 1024];
    let compressed_exact = gzip_bytes(&exact);
    let (status, _, body) = run_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        HeaderMap::new(),
        false,
        StatusCode::OK,
        &compressed_exact,
        1024,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), exact.as_slice());

    let valid = gzip_bytes(b"malformed candidates");
    let truncated = valid[..valid.len() - 5].to_vec();
    let mut trailing = valid.clone();
    trailing.extend_from_slice(b"trailing-garbage");
    for bad in [
        b"not gzip".to_vec(),
        truncated,
        trailing,
        Vec::new(),
        b"\x1f\x8b\x08\x00".to_vec(),
    ] {
        let (status, headers, _) = run_gunzip(
            &reply,
            Method::GET,
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            StatusCode::OK,
            &bad,
            4096,
        )
        .await;
        assert_eq!(status, StatusCode::INTERNAL_SERVER_ERROR, "{bad:?}");
        assert!(headers.get(header::CONTENT_ENCODING).is_none());
        assert!(headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.starts_with("text/plain")));
    }

    let valid = gzip_bytes(b"body error path");
    let mut response =
        Response::new(ChunkedBody::failing(vec![Bytes::from(valid[..6].to_vec())], 1).boxed());
    response
        .headers_mut()
        .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
    let request = HeaderMap::new();
    let response = polish(response, &meta(&request), &reply, 4096).await;
    assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());

    let huge = Bytes::from(vec![0u8; 70 * 1024]);
    let body = ChunkedBody::new(vec![huge]).boxed();
    assert!(collect_limited(body, 64 * 1024).await.is_err());
}

#[tokio::test]
async fn gunzip_head_and_bodyless_statuses_strip_encoding_headers() {
    let plain = b"bodyless gzip response payload".to_vec();
    let compressed = gzip_bytes(&plain);
    let reply = gunzip_reply();
    for (method, status) in [
        (Method::HEAD, StatusCode::OK),
        (Method::GET, StatusCode::NO_CONTENT),
        (Method::GET, StatusCode::NOT_MODIFIED),
    ] {
        let (got, headers, body) = run_gunzip(
            &reply,
            method.clone(),
            Version::HTTP_11,
            HeaderMap::new(),
            false,
            status,
            &compressed,
            4096,
        )
        .await;
        assert_eq!(got, status, "{method}");
        assert!(headers.get(header::CONTENT_ENCODING).is_none(), "{method}");
        assert!(headers.get(header::CONTENT_LENGTH).is_none(), "{method}");
        assert!(headers.get(header::ACCEPT_RANGES).is_none(), "{method}");
        assert_eq!(
            headers
                .get(header::ETAG)
                .and_then(|value| value.to_str().ok()),
            Some("W/\"strong\""),
            "{method}"
        );
        assert_eq!(
            headers
                .get("content-md5")
                .and_then(|value| value.to_str().ok()),
            Some("deadbeef"),
            "{method}"
        );
        assert!(body.is_empty(), "{method}");
    }

    let mut accept = HeaderMap::new();
    accept.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip"));
    let (status, headers, body) = run_gunzip(
        &reply,
        Method::HEAD,
        Version::HTTP_11,
        accept,
        false,
        StatusCode::OK,
        &compressed,
        4096,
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
    assert_eq!(
        headers
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("\"strong\"")
    );
    assert_eq!(body.as_ref(), compressed.as_slice());
}

#[tokio::test]
async fn gunzip_precedes_sub_filter_and_gzip() {
    let plain = b"foo foo";
    let compressed = gzip_bytes(plain);
    let mut reply = gunzip_reply();
    reply.body.sub_filters.push(crate::config::SubFilter {
        search: crate::vars::Template::literal("foo"),
        replacement: crate::vars::Template::literal("BAR"),
    });
    reply.body.sub_types = vec!["text/plain".to_string()];
    // on сохраняет уже ослабленный gunzip ETag; off удалил бы оба валидатора.
    reply.body.sub_last_modified = true;
    let (status, headers, body) = run_gunzip(
        &reply,
        Method::GET,
        Version::HTTP_11,
        HeaderMap::new(),
        false,
        StatusCode::OK,
        &compressed,
        4096,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body.as_ref(), b"BAR foo");
    assert!(headers.get(header::CONTENT_ENCODING).is_none());
    assert_eq!(
        headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok()),
        Some("7")
    );
    assert_eq!(
        headers
            .get(header::ETAG)
            .and_then(|value| value.to_str().ok()),
        Some("W/\"strong\"")
    );
}
