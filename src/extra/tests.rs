//! Модульные тесты `extra`; сценарии перенесены из монолитного `extra.rs` без изменений.

use super::*;

use crate::trace;

#[test]
fn rounded_size_and_utc_stamp() {
    assert_eq!(human_size(12), "12");
    // nginx показывает байты до 10000, затем округляет K/M/G.
    assert_eq!(human_size(1536), "1536");
    assert_eq!(human_size(10_000), "10K");
    assert_eq!(human_size(1_048_576), "1M");
    assert_eq!(stamp(Some(UNIX_EPOCH), false), "01-Jan-1970 00:00");
}

#[test]
fn live_assigns_unique_request_ids_and_counts_status_classes() {
    let live = Live::new();
    assert_eq!(live.request(), 1);
    assert_eq!(live.request(), 2);
    for status in [101, 200, 204, 301, 404, 502, 999] {
        live.response(status);
    }
    assert_eq!(live.requests.load(Ordering::Relaxed), 2);
    assert_eq!(live.next_request_id.load(Ordering::Relaxed), 2);
    assert_eq!(live.responses_1xx.load(Ordering::Relaxed), 1);
    assert_eq!(live.responses_2xx.load(Ordering::Relaxed), 2);
    assert_eq!(live.responses_3xx.load(Ordering::Relaxed), 1);
    assert_eq!(live.responses_4xx.load(Ordering::Relaxed), 1);
    assert_eq!(live.responses_5xx.load(Ordering::Relaxed), 1);
    assert_eq!(live.responses_other.load(Ordering::Relaxed), 1);
}

#[test]
fn bad_link_does_not_open_a_path() {
    assert!(unlock_uri("/wrong/note.txt", "s3cret").is_err());
    let token = link_token("/note.txt", "s3cret");
    assert_eq!(
        unlock_uri(&format!("/{token}/note.txt"), "s3cret").as_deref(),
        Ok("/note.txt")
    );
}

#[test]
fn missing_referer_needs_none() {
    let rules = Referers {
        none: true,
        blocked: false,
        server_names: false,
        exact: vec!["example.com".to_string()],
        suffix: Vec::new(),
    };
    assert!(referer_allows(&rules, None, Some("t")));
    assert!(!referer_allows(
        &rules,
        Some("http://evil.test/x"),
        Some("t")
    ));
    assert!(referer_allows(
        &rules,
        Some("http://example.com/a"),
        Some("t")
    ));
}

use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, UNIX_EPOCH};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::server::Server;

struct Running {
    server: Arc<Server>,
    addr: SocketAddr,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl Running {
    async fn boot(dir: &Path) -> Self {
        let config = crate::config::load(dir.join("nginx.conf")).unwrap();
        let server = Arc::new(Server::bind(config).await.unwrap());
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let running = Arc::clone(&server);
        let task = tokio::spawn(async move {
            running.serve(token).await.unwrap();
        });
        Self {
            server,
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

fn slash(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn write_conf(dir: &Path, server: &str) {
    let text = format!(
        "worker_shutdown_timeout 1s;\nevents {{ worker_connections 64; }}\nhttp {{\nclient_header_timeout 2s;\nclient_body_timeout 2s;\nsend_timeout 2s;\n{server}\n}}\n"
    );
    std::fs::write(dir.join("nginx.conf"), text).unwrap();
}

fn get(path: &str, headers: &[&str]) -> String {
    let mut out = format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n");
    for header in headers {
        out.push_str(header);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

async fn ask(addr: SocketAddr, request: &str) -> String {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    let buf = timeout(
        Duration::from_secs(8),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap()
    .unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn body_of(raw: &str) -> &str {
    raw.split_once("\r\n\r\n")
        .map(|(_, body)| body)
        .unwrap_or("")
}

async fn ask_bytes(addr: SocketAddr, request: &str) -> Vec<u8> {
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(request.as_bytes()).await.unwrap();
    timeout(
        Duration::from_secs(8),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap()
    .unwrap()
}

fn split_raw(raw: &[u8]) -> (&[u8], &[u8]) {
    let pos = raw.windows(4).position(|part| part == b"\r\n\r\n").unwrap();
    (&raw[..pos], &raw[pos + 4..])
}

fn status_has(raw: &[u8], code: &str) -> bool {
    let line = raw.split(|&byte| byte == b'\r').next().unwrap_or(b"");
    String::from_utf8_lossy(line).contains(code)
}

fn call(method: &str, path: &str, extra: &str, body: &str) -> String {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n");
    if !extra.is_empty() {
        out.push_str(extra);
        if !extra.ends_with("\r\n") {
            out.push_str("\r\n");
        }
    }
    if !extra.to_ascii_lowercase().contains("content-length") && !body.is_empty() {
        out.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out
}

fn be_atom(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
    let size = u32::try_from(8 + payload.len()).unwrap();
    let mut out = size.to_be_bytes().to_vec();
    out.extend_from_slice(kind);
    out.extend_from_slice(payload);
    out
}

fn full_box(payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0];
    out.extend_from_slice(payload);
    out
}

fn sample_mp4() -> Vec<u8> {
    let draft = moov_at(0);
    moov_at(u64::try_from(draft.len()).unwrap())
        .into_iter()
        .chain(b"AAAABBBB".iter().copied())
        .collect()
}

fn moov_at(offset: u64) -> Vec<u8> {
    let mut mdhd = Vec::new();
    mdhd.extend(0u32.to_be_bytes());
    mdhd.extend(0u32.to_be_bytes());
    mdhd.extend(1000u32.to_be_bytes());
    mdhd.extend(2000u32.to_be_bytes());
    mdhd.extend(0u16.to_be_bytes());
    mdhd.extend(0u16.to_be_bytes());
    let mdhd = be_atom(b"mdhd", &full_box(&mdhd));
    let mut hdlr = Vec::new();
    hdlr.extend(0u32.to_be_bytes());
    hdlr.extend_from_slice(b"vide");
    hdlr.extend_from_slice(&[0; 12]);
    hdlr.push(0);
    let hdlr = be_atom(b"hdlr", &full_box(&hdlr));
    let mut stts = 1u32.to_be_bytes().to_vec();
    stts.extend(2u32.to_be_bytes());
    stts.extend(1000u32.to_be_bytes());
    let stts = be_atom(b"stts", &full_box(&stts));
    let mut stss = 1u32.to_be_bytes().to_vec();
    stss.extend(1u32.to_be_bytes());
    let stss = be_atom(b"stss", &full_box(&stss));
    let mut stsc = 1u32.to_be_bytes().to_vec();
    stsc.extend(1u32.to_be_bytes());
    stsc.extend(2u32.to_be_bytes());
    stsc.extend(1u32.to_be_bytes());
    let stsc = be_atom(b"stsc", &full_box(&stsc));
    let mut stsz = 4u32.to_be_bytes().to_vec();
    stsz.extend(2u32.to_be_bytes());
    let stsz = be_atom(b"stsz", &full_box(&stsz));
    let mut stco = 1u32.to_be_bytes().to_vec();
    stco.extend(u32::try_from(offset).unwrap().to_be_bytes());
    let stco = be_atom(b"stco", &full_box(&stco));
    let mut stbl = Vec::new();
    stbl.extend(stts);
    stbl.extend(stss);
    stbl.extend(stsc);
    stbl.extend(stsz);
    stbl.extend(stco);
    let minf = be_atom(b"minf", &be_atom(b"stbl", &stbl));
    let mut mdia = mdhd;
    mdia.extend(hdlr);
    mdia.extend(minf);
    be_atom(b"moov", &be_atom(b"trak", &be_atom(b"mdia", &mdia)))
}

fn load_err(text: &str) -> String {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("nginx.conf"), text).unwrap();
    crate::config::load(dir.path().join("nginx.conf"))
        .unwrap_err()
        .to_string()
}

#[tokio::test]
async fn directory_lists_a_file_and_does_not_link_outside() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    std::fs::write(jail.join("shown.txt"), vec![b'x'; 1536]).unwrap();
    std::fs::write(jail.join("a..b"), "skip").unwrap();
    std::fs::write(dir.path().join("outside.txt"), "OUTSIDE").unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ autoindex on; autoindex_exact_size off; }} location /json/ {{ alias \"{root}\"; autoindex on; autoindex_format json; }} location /xml/ {{ alias \"{root}\"; autoindex on; autoindex_format xml; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let html = ask(running.addr, &get("/", &[])).await;
    let page = body_of(&html);
    assert!(html.contains("HTTP/1.1 200"), "{html}");
    assert!(page.contains("href=\"shown.txt\""), "{page}");
    assert!(page.contains("1536"), "{page}");
    assert!(!page.contains("2K"), "{page}");
    assert!(!page.contains("href=\"../\""), "{page}");
    assert!(!page.contains("href=\"a..b\""), "{page}");
    assert!(!page.contains("outside.txt"), "{page}");
    let file = ask(running.addr, &get("/shown.txt", &[])).await;
    assert_eq!(body_of(&file), "x".repeat(1536).as_str());
    assert!(!body_of(&file).contains("<html"));
    let json = ask(running.addr, &get("/json/", &[])).await;
    let list = body_of(&json);
    assert!(json.contains("content-type: application/json"), "{json}");
    assert!(list.starts_with("[\r\n"), "{list}");
    assert!(list.contains("\"name\":\"shown.txt\""), "{list}");
    assert!(list.contains("\"type\":\"file\""), "{list}");
    assert!(list.contains("\"size\":1536"), "{list}");
    assert!(list.ends_with("\"size\":1536 }\r\n]"), "{list}");
    assert!(!list.contains('<'), "{list}");
    let xml = ask(running.addr, &get("/xml/", &[])).await;
    let doc = body_of(&xml);
    assert!(xml.contains("HTTP/1.1 200"), "{xml}");
    assert!(
        xml.contains("content-type: text/xml; charset=utf-8"),
        "{xml}"
    );
    assert!(
        doc.starts_with("<?xml version=\"1.0\"?>\r\n<list>\r\n"),
        "{doc}"
    );
    assert!(doc.contains(">shown.txt</file>"), "{doc}");
    assert!(doc.contains(" size=\"1536\""), "{doc}");
    assert!(doc.ends_with("</list>\r\n"), "{doc}");
    running.stop().await;
}

#[tokio::test]
async fn random_index_returns_one_of_the_files() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::create_dir(root_dir.join("empty")).unwrap();
    std::fs::write(root_dir.join("a.txt"), "ALPHA-FILE").unwrap();
    std::fs::write(root_dir.join("b.txt"), "BETA-FILE").unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ random_index on; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let chosen = ask(running.addr, &get("/", &[])).await;
    let page = body_of(&chosen);
    let alpha = page.contains("ALPHA-FILE");
    let beta = page.contains("BETA-FILE");
    assert!(alpha ^ beta, "{page}");
    let empty = ask(running.addr, &get("/empty/", &[])).await;
    assert!(empty.contains("HTTP/1.1 403"), "{empty}");
    assert!(!body_of(&empty).contains("ALPHA-FILE"), "{empty}");
    running.stop().await;
}

#[tokio::test]
async fn autoindex_exact_size_html_boundaries_and_default_on() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    let sizes: [(u64, &str); 6] = [
        (0, "      0"),
        (1, "      1"),
        (1023, "   1023"),
        (1024, "   1024"),
        (1536, "   1536"),
        (1_048_576, "     1M"),
    ];
    for &(size, _) in &sizes {
        std::fs::write(root_dir.join(format!("f{size}")), vec![b'x'; size as usize]).unwrap();
    }
    std::fs::create_dir(root_dir.join("sub")).unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location /exact/ {{ alias \"{root}\"; autoindex on; }} location /brief/ {{ alias \"{root}\"; autoindex on; autoindex_exact_size off; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let exact = ask(running.addr, &get("/exact/", &[])).await;
    assert!(exact.contains("HTTP/1.1 200"), "{exact}");
    let exact_page = body_of(&exact);
    let brief = ask(running.addr, &get("/brief/", &[])).await;
    assert!(brief.contains("HTTP/1.1 200"), "{brief}");
    let brief_page = body_of(&brief);
    for &(size, brief_field) in &sizes {
        let name = format!(">f{size}</a>");
        let exact_line = exact_page
            .lines()
            .find(|line| line.contains(&name))
            .unwrap_or_else(|| panic!("нет {name}: {exact_page}"));
        assert!(
            exact_line.ends_with(&format!(" {:>19}", size)),
            "{exact_line}"
        );
        let brief_line = brief_page
            .lines()
            .find(|line| line.contains(&name))
            .unwrap_or_else(|| panic!("нет {name}: {brief_page}"));
        assert!(
            brief_line.ends_with(&format!(" {brief_field}")),
            "{brief_line}"
        );
    }
    let exact_dir = exact_page
        .lines()
        .find(|line| line.contains(">sub/</a>"))
        .unwrap();
    assert!(exact_dir.ends_with(&format!(" {:>19}", "-")), "{exact_dir}");
    let brief_dir = brief_page
        .lines()
        .find(|line| line.contains(">sub/</a>"))
        .unwrap();
    assert!(brief_dir.ends_with(&format!(" {:>7}", "-")), "{brief_dir}");
    running.stop().await;
}

#[tokio::test]
async fn autoindex_localtime_and_json_xml_ignore_html_only_options() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    let fixed = UNIX_EPOCH + Duration::from_secs(1_577_934_245);
    let file = root_dir.join("when.bin");
    std::fs::write(&file, vec![b'x'; 20_000]).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(fixed)
        .unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location /utc/ {{ alias \"{root}\"; autoindex on; }} location /local/ {{ alias \"{root}\"; autoindex on; autoindex_localtime on; }} location /json/ {{ alias \"{root}\"; autoindex on; autoindex_format json; autoindex_exact_size off; autoindex_localtime on; }} location /xml/ {{ alias \"{root}\"; autoindex on; autoindex_format xml; autoindex_exact_size off; autoindex_localtime on; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let utc_page = ask(running.addr, &get("/utc/", &[])).await;
    let utc_body = body_of(&utc_page);
    let local_page = ask(running.addr, &get("/local/", &[])).await;
    let local_body = body_of(&local_page);
    let utc_stamp = stamp(Some(fixed), false);
    let local_stamp = stamp(Some(fixed), true);
    let utc_line = utc_body
        .lines()
        .find(|line| line.contains(">when.bin</a>"))
        .unwrap();
    let local_line = local_body
        .lines()
        .find(|line| line.contains(">when.bin</a>"))
        .unwrap();
    assert!(utc_line.contains(&utc_stamp), "{utc_line}");
    assert!(local_line.contains(&local_stamp), "{local_line}");
    assert!(
        utc_line.ends_with(&format!(" {:>19}", 20_000)),
        "{utc_line}"
    );
    assert!(
        local_line.ends_with(&format!(" {:>19}", 20_000)),
        "{local_line}"
    );
    if utc_stamp != local_stamp {
        assert!(!utc_line.contains(&local_stamp), "{utc_line}");
        assert!(!local_line.contains(&utc_stamp), "{local_line}");
    }

    let json = ask(running.addr, &get("/json/", &[])).await;
    assert!(
        json.to_ascii_lowercase()
            .contains("content-type: application/json"),
        "{json}"
    );
    let json_body = body_of(&json);
    assert!(json_body.contains("\"name\":\"when.bin\""), "{json_body}");
    assert!(json_body.contains("\"size\":20000"), "{json_body}");
    assert!(
        json_body.contains("\"mtime\":\"Thu, 02 Jan 2020 03:04:05 GMT\""),
        "{json_body}"
    );

    let xml = ask(running.addr, &get("/xml/", &[])).await;
    assert!(
        xml.to_ascii_lowercase()
            .contains("content-type: text/xml; charset=utf-8"),
        "{xml}"
    );
    let xml_body = body_of(&xml);
    assert!(
        xml_body.contains("<file mtime=\"2020-01-02T03:04:05Z\" size=\"20000\">when.bin</file>"),
        "{xml_body}"
    );
    running.stop().await;
}

#[tokio::test]
async fn autoindex_jsonp_callback_validation_head_and_fallback() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    let list_dir = root_dir.join("list");
    std::fs::create_dir_all(&list_dir).unwrap();
    std::fs::create_dir(root_dir.join("empty")).unwrap();
    let fixed = UNIX_EPOCH + Duration::from_secs(1_577_934_245);
    let file = list_dir.join("hello.txt");
    std::fs::write(&file, vec![b'x'; 20_000]).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(&file)
        .unwrap()
        .set_modified(fixed)
        .unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location /list/ {{ autoindex on; autoindex_format jsonp; autoindex_exact_size off; autoindex_localtime on; }} location /empty/ {{ autoindex on; autoindex_format jsonp; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let expected_json = concat!(
        "[\r\n",
        "{ \"name\":\"hello.txt\", \"type\":\"file\", ",
        "\"mtime\":\"Thu, 02 Jan 2020 03:04:05 GMT\", \"size\":20000 }\r\n",
        "]"
    );
    let listed = ask(running.addr, &get("/list/?callback=show", &[])).await;
    assert!(listed.contains("HTTP/1.1 200"), "{listed}");
    assert!(
        listed
            .to_ascii_lowercase()
            .contains("content-type: application/javascript"),
        "{listed}"
    );
    assert_eq!(
        body_of(&listed),
        format!("/* callback */\r\nshow({expected_json});")
    );

    let empty = ask(running.addr, &get("/empty/?callback=cb", &[])).await;
    assert!(empty.contains("HTTP/1.1 200"), "{empty}");
    assert!(
        empty
            .to_ascii_lowercase()
            .contains("content-type: application/javascript"),
        "{empty}"
    );
    assert_eq!(body_of(&empty), "/* callback */\r\ncb([\r\n]);");

    for target in [
        "/list/",
        "/list/?callback=",
        "/list/?callback",
        "/list/?other=1",
        "/list/?callback=&callback=show",
    ] {
        let response = ask(running.addr, &get(target, &[])).await;
        assert!(response.contains("HTTP/1.1 200"), "{target}: {response}");
        let lower = response.to_ascii_lowercase();
        assert!(
            lower.contains("content-type: application/json"),
            "{target}: {response}"
        );
        let body = body_of(&response);
        assert_eq!(body, expected_json, "{target}");
    }

    let case_and_duplicate = ask(
        running.addr,
        &get("/list/?x=1&CALLBACK=First.ok_2&callback=second", &[]),
    )
    .await;
    assert!(
        body_of(&case_and_duplicate).starts_with("/* callback */\r\nFirst.ok_2([\r\n"),
        "{case_and_duplicate}"
    );
    let allowed = "a".repeat(128);
    let longest = ask(
        running.addr,
        &get(&format!("/list/?callback={allowed}"), &[]),
    )
    .await;
    assert!(longest.contains("HTTP/1.1 200"), "{longest}");
    assert!(
        body_of(&longest).starts_with(&format!("/* callback */\r\n{allowed}([\r\n")),
        "{longest}"
    );

    for query in [
        "callback=foo-bar",
        "callback=a%22b",
        "callback=alert(1)",
        "callback=a$b",
        "callback=%3Cscript%3E",
        "callback=a+b",
        "callback=a%2Eb",
    ] {
        let response = ask(running.addr, &get(&format!("/list/?{query}"), &[])).await;
        assert!(response.contains("HTTP/1.1 400"), "{query}: {response}");
    }
    let too_long = "a".repeat(129);
    let rejected = ask(
        running.addr,
        &get(&format!("/list/?callback={too_long}"), &[]),
    )
    .await;
    assert!(rejected.contains("HTTP/1.1 400"), "{rejected}");

    let get_response = ask(running.addr, &get("/list/?callback=show", &[])).await;
    let body_length = body_of(&get_response).len();
    let head_response = ask(
        running.addr,
        "HEAD /list/?callback=show HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(head_response.contains("HTTP/1.1 200"), "{head_response}");
    let head_lower = head_response.to_ascii_lowercase();
    assert!(
        head_lower.contains("content-type: application/javascript"),
        "{head_response}"
    );
    assert!(
        head_lower.contains(&format!("content-length: {body_length}")),
        "{head_response}"
    );
    assert_eq!(body_of(&head_response), "");
    running.stop().await;
}

#[test]
fn autoindex_options_parse_inherit_override_and_reject_bad_values() {
    let parse = |text: &str| -> crate::config::Config {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(path).unwrap()
    };
    let extra_at = |config: &crate::config::Config, path: &str| -> Extra {
        config
            .sites
            .iter()
            .flat_map(|site| site.locations.iter())
            .find(|location| {
                matches!(
                    &location.kind,
                    crate::config::LocationKind::Prefix { path: prefix, .. }
                        if prefix == path
                )
            })
            .unwrap_or_else(|| panic!("нет location {path}"))
            .extra
            .clone()
    };

    let defaults = parse(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root /tmp; location / { autoindex on; } } }",
    );
    let extra = extra_at(&defaults, "/");
    assert!(extra.autoindex);
    assert!(extra.exact_size);
    assert!(!extra.localtime);
    assert_eq!(extra.format, IndexFormat::Html);

    let inherited = parse(concat!(
        "events { worker_connections 8; } http {",
        "autoindex on; autoindex_exact_size off; autoindex_localtime on; ",
        "autoindex_format jsonp;",
        "server { listen 127.0.0.1:9; root /tmp;",
        " location /inherited/ { }",
        " location /overridden/ { autoindex off; autoindex_exact_size on; ",
        "autoindex_localtime off; autoindex_format xml; }",
        "} }"
    ));
    let http_inherited = extra_at(&inherited, "/inherited/");
    assert!(http_inherited.autoindex);
    assert!(!http_inherited.exact_size);
    assert!(http_inherited.localtime);
    assert_eq!(http_inherited.format, IndexFormat::Jsonp);
    let location_overridden = extra_at(&inherited, "/overridden/");
    assert!(!location_overridden.autoindex);
    assert!(location_overridden.exact_size);
    assert!(!location_overridden.localtime);
    assert_eq!(location_overridden.format, IndexFormat::Xml);

    let server_set = parse(concat!(
        "events { worker_connections 8; } http {",
        "autoindex on; autoindex_exact_size off;",
        "server { listen 127.0.0.1:9; root /tmp; ",
        "autoindex_localtime off; autoindex_format json;",
        " location /server-inherited/ { }",
        " location /server-overridden/ { autoindex_format html; }",
        "} }"
    ));
    let server_inherited = extra_at(&server_set, "/server-inherited/");
    assert!(server_inherited.autoindex);
    assert!(!server_inherited.exact_size);
    assert!(!server_inherited.localtime);
    assert_eq!(server_inherited.format, IndexFormat::Json);
    let location_format = extra_at(&server_set, "/server-overridden/");
    assert!(location_format.autoindex);
    assert!(!location_format.exact_size);
    assert!(!location_format.localtime);
    assert_eq!(location_format.format, IndexFormat::Html);

    let base = |body: &str| {
        format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; root /tmp; location / {{ {body} }} }} }}"
        )
    };
    for (body, name) in [
        ("autoindex on; autoindex off;", "autoindex"),
        (
            "autoindex_exact_size on; autoindex_exact_size off;",
            "autoindex_exact_size",
        ),
        (
            "autoindex_localtime on; autoindex_localtime off;",
            "autoindex_localtime",
        ),
        (
            "autoindex_format html; autoindex_format json;",
            "autoindex_format",
        ),
    ] {
        let err = load_err(&base(body));
        assert!(
            err.contains(name) && err.contains("повторяется"),
            "{body}: {err}"
        );
    }
    for (body, name) in [
        ("autoindex maybe;", "autoindex"),
        ("autoindex_exact_size yes;", "autoindex_exact_size"),
        ("autoindex_localtime 1;", "autoindex_localtime"),
        ("autoindex_format yaml;", "autoindex_format"),
    ] {
        let err = load_err(&base(body));
        assert!(err.contains(name), "{body}: {err}");
    }
    for body in [
        "autoindex;",
        "autoindex on off;",
        "autoindex_exact_size;",
        "autoindex_localtime on off;",
        "autoindex_format;",
        "autoindex_format json xml;",
    ] {
        let err = load_err(&base(body));
        assert!(!err.trim().is_empty(), "{body}");
    }
}

#[tokio::test]
async fn stub_status_shows_the_live_active_count() {
    let dir = tempfile::tempdir().unwrap();
    write_conf(
        dir.path(),
        "server { listen 127.0.0.1:0; location / { stub_status; } }",
    );
    let running = Running::boot(dir.path()).await;
    let mut parked = TcpStream::connect(running.addr).await.unwrap();
    parked
        .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n")
        .await
        .unwrap();
    let started = std::time::Instant::now();
    while running.server.active() == 0 {
        if started.elapsed() > Duration::from_secs(2) {
            panic!("соединение не принято");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let text = ask(
        running.addr,
        &get(
            "/",
            &["Authorization: secret", "Cookie: uid=should-not-appear"],
        ),
    )
    .await;
    let body = body_of(&text);
    assert!(body.contains("Active connections: 2 "), "{body}");
    assert!(body.contains("server accepts handled requests\n"), "{body}");
    let numbers: Vec<u64> = body
        .lines()
        .nth(2)
        .unwrap_or("")
        .split_whitespace()
        .map(|item| item.parse().unwrap())
        .collect();
    assert_eq!(numbers.len(), 3, "{body}");
    assert!(numbers.iter().all(|item| *item > 0), "{body}");
    assert!(body.contains("Reading: 0 Writing: 0 Waiting: 0 "), "{body}");
    assert!(!body.contains("secret"), "{body}");
    assert!(!body.contains("should-not-appear"), "{body}");
    drop(parked);
    running.stop().await;
}

#[tokio::test]
async fn bad_referer_is_forbidden_and_none_allows_a_missing_one() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::write(root_dir.join("note.txt"), "REFERER-FILE").unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ valid_referers none example.com; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let open = ask(running.addr, &get("/note.txt", &[])).await;
    assert!(open.contains("HTTP/1.1 200"), "{open}");
    assert!(body_of(&open).contains("REFERER-FILE"), "{open}");
    let denied = ask(
        running.addr,
        &get("/note.txt", &["Referer: http://evil.test/x"]),
    )
    .await;
    assert!(denied.contains("HTTP/1.1 403"), "{denied}");
    assert!(!body_of(&denied).contains("REFERER-FILE"), "{denied}");
    running.stop().await;
}

#[tokio::test]
async fn wrong_secure_link_is_forbidden_and_hides_the_file() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::write(root_dir.join("note.txt"), "NOTE-BYTES").unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ secure_link_secret s3cret; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let token = link_token("/note.txt", "s3cret");
    let good = ask(running.addr, &get(&format!("/{token}/note.txt"), &[])).await;
    assert!(good.contains("HTTP/1.1 200"), "{good}");
    assert_eq!(body_of(&good), "NOTE-BYTES");
    let bad = ask(running.addr, &get("/wrong/note.txt", &[])).await;
    assert!(bad.contains("HTTP/1.1 403"), "{bad}");
    assert!(!bad.contains("NOTE-BYTES"), "{bad}");
    running.stop().await;
}

#[tokio::test]
async fn modern_secure_link_checks_signature_and_expiry_through_if() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::write(root_dir.join("note.txt"), "SECURE-NOTE").unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{
                secure_link $arg_md5,$arg_expires;
                secure_link_md5 \"$secure_link_expires$uri$remote_addr s3cret\";
                if ($secure_link = \"\") {{ return 403; }}
                if ($secure_link = \"0\") {{ return 410; }}
            }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let sign =
        |expires: &str| md5_base64url(format!("{expires}/note.txt127.0.0.1 s3cret").as_bytes());
    let future = "4102444800";
    let good = ask(
        running.addr,
        &get(
            &format!("/note.txt?md5={}&expires={future}", sign(future)),
            &[],
        ),
    )
    .await;
    assert!(good.contains("HTTP/1.1 200"), "{good}");
    assert_eq!(body_of(&good), "SECURE-NOTE");

    let expired = ask(
        running.addr,
        &get(&format!("/note.txt?md5={}&expires=1", sign("1")), &[]),
    )
    .await;
    assert!(expired.contains("HTTP/1.1 410"), "{expired}");
    assert!(!expired.contains("SECURE-NOTE"), "{expired}");

    let mut bad = sign(future);
    bad.replace_range(..1, if bad.starts_with('A') { "B" } else { "A" });
    let invalid = ask(
        running.addr,
        &get(&format!("/note.txt?md5={bad}&expires={future}"), &[]),
    )
    .await;
    assert!(invalid.contains("HTTP/1.1 403"), "{invalid}");
    assert!(!invalid.contains("SECURE-NOTE"), "{invalid}");

    let missing = ask(running.addr, &get("/note.txt", &[])).await;
    assert!(missing.contains("HTTP/1.1 403"), "{missing}");
    running.stop().await;
}

#[tokio::test]
async fn secure_link_variables_are_visible_without_if() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    let root = slash(&root_dir);
    let hash_hello = md5_base64url(b"hello");
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\";
                location /vars {{
                    secure_link $arg_md5,$arg_expires;
                    secure_link_md5 hello;
                    return 200 \"$secure_link|$secure_link_expires\";
                }}
                location /noexp {{
                    secure_link $arg_md5;
                    secure_link_md5 hello;
                    return 200 \"$secure_link|$secure_link_expires\";
                }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let valid = ask(
        running.addr,
        &get(&format!("/vars?md5={hash_hello}&expires=4102444800"), &[]),
    )
    .await;
    assert!(valid.contains("HTTP/1.1 200"), "{valid}");
    assert_eq!(body_of(&valid), "1|4102444800");

    let expired = ask(
        running.addr,
        &get(&format!("/vars?md5={hash_hello}&expires=1"), &[]),
    )
    .await;
    assert!(expired.contains("HTTP/1.1 200"), "{expired}");
    assert_eq!(body_of(&expired), "0|1");

    let invalid = ask(running.addr, &get("/vars?md5=bad&expires=4102444800", &[])).await;
    assert!(invalid.contains("HTTP/1.1 200"), "{invalid}");
    assert_eq!(body_of(&invalid), "|4102444800");

    let no_expiry = ask(running.addr, &get(&format!("/noexp?md5={hash_hello}"), &[])).await;
    assert!(no_expiry.contains("HTTP/1.1 200"), "{no_expiry}");
    assert_eq!(body_of(&no_expiry), "1|");
    running.stop().await;
}

#[tokio::test]
async fn secure_link_server_level_if_uses_server_policy() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::write(root_dir.join("note.txt"), "SERVER-LEVEL").unwrap();
    let root = slash(&root_dir);
    let hash_hello = md5_base64url(b"hello");
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\";
                secure_link $arg_md5,$arg_expires;
                secure_link_md5 hello;
                if ($secure_link = \"\") {{ return 403; }}
                if ($secure_link = \"0\") {{ return 410; }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let good = ask(
        running.addr,
        &get(
            &format!("/note.txt?md5={hash_hello}&expires=4102444800"),
            &[],
        ),
    )
    .await;
    assert!(good.contains("HTTP/1.1 200"), "{good}");
    assert_eq!(body_of(&good), "SERVER-LEVEL");
    let expired = ask(
        running.addr,
        &get(&format!("/note.txt?md5={hash_hello}&expires=1"), &[]),
    )
    .await;
    assert!(expired.contains("HTTP/1.1 410"), "{expired}");
    let invalid = ask(running.addr, &get("/note.txt", &[])).await;
    assert!(invalid.contains("HTTP/1.1 403"), "{invalid}");
    running.stop().await;
}

#[tokio::test]
async fn second_request_keeps_the_same_uid_cookie() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::write(root_dir.join("hello.txt"), "HELLO").unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!("server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ userid on; }} }}"),
    );
    let running = Running::boot(dir.path()).await;
    let first = ask(running.addr, &get("/hello.txt", &[])).await;
    let cookie = first
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap_or_else(|| panic!("нет куки: {first}"));
    assert!(cookie.contains("uid="), "{cookie}");
    assert!(cookie.contains("Path=/"), "{cookie}");
    assert!(cookie.contains("HttpOnly"), "{cookie}");
    assert!(
        !cookie
            .split(';')
            .any(|part| part.trim().eq_ignore_ascii_case("Secure")),
        "{cookie}"
    );
    let value = cookie
        .split_once("uid=")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .trim();
    let second = ask(
        running.addr,
        &get("/hello.txt", &[&format!("Cookie: uid={value}")]),
    )
    .await;
    assert!(
        !second
            .lines()
            .any(|line| line.to_ascii_lowercase().starts_with("set-cookie:")),
        "{second}"
    );
    assert!(body_of(&second).contains("HELLO"), "{second}");
    running.stop().await;
}

#[test]
fn not_yet_accepted_directive_fails_load() {
    let err = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { root /tmp; secure_link a; } } }\n",
    );
    assert!(err.contains("secure_link"), "{err}");
    assert!(err.contains("ещё не принимается"), "{err}");
    let geoip = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { root /tmp; geoip_org country.dat; } } }\n",
    );
    assert!(geoip.contains("geoip_org"), "{geoip}");
    assert!(geoip.contains("ещё не принимается"), "{geoip}");
}

#[test]
fn secure_link_config_validation_and_inheritance() {
    let base = |body: &str| {
        format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; root /tmp; location / {{ {body} }} }} }}"
        )
    };
    let duplicate = load_err(&base(
        "secure_link $arg_a; secure_link $arg_b; secure_link_md5 hello;",
    ));
    assert!(duplicate.contains("secure_link"), "{duplicate}");
    assert!(duplicate.contains("повтор"), "{duplicate}");
    let duplicate_md5 = load_err(&base(
        "secure_link $arg_a; secure_link_md5 one; secure_link_md5 two;",
    ));
    assert!(
        duplicate_md5.contains("secure_link_md5") && duplicate_md5.contains("повтор"),
        "{duplicate_md5}"
    );
    let empty = load_err(&base("secure_link $arg_a; secure_link_md5 \"\";"));
    assert!(empty.contains("secure_link_md5"), "{empty}");
    let empty_link = load_err(&base("secure_link \"\"; secure_link_md5 hello;"));
    assert!(empty_link.contains("secure_link"), "{empty_link}");
    let unknown = load_err(&base(
        "secure_link $arg_a; secure_link_md5 \"$unknown_secret\";",
    ));
    assert!(unknown.contains("unknown_secret"), "{unknown}");
    let mixed = load_err(&base(
        "secure_link_secret s; secure_link $arg_a; secure_link_md5 hello;",
    ));
    assert!(mixed.contains("secure_link_secret"), "{mixed}");
    let mixed_after = load_err(&base(
        "secure_link $arg_a; secure_link_md5 hello; secure_link_secret s;",
    ));
    assert!(mixed_after.contains("secure_link_secret"), "{mixed_after}");

    let load_ok = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path).unwrap();
    };
    load_ok(
        "events { worker_connections 8; } http { secure_link $arg_a,$arg_b; secure_link_md5 hello; server { listen 127.0.0.1:9; root /tmp; location / { } } }",
    );
    load_ok(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root /tmp; secure_link $arg_a,$arg_b; secure_link_md5 hello; } }",
    );
    // Дочерняя локация может переопределить унаследованную пару.
    load_ok(
        "events { worker_connections 8; } http { secure_link $arg_a,$arg_b; secure_link_md5 hello; server { listen 127.0.0.1:9; root /tmp; location / { secure_link $arg_c,$arg_d; } } }",
    );
}

#[test]
fn referer_hash_bucket_size_is_unknown() {
    let err = load_err(
        "events { worker_connections 8; } http { referer_hash_bucket_size 64; server { listen 127.0.0.1:9; root /tmp; } }\n",
    );
    assert!(err.contains("неизвестная директива"), "{err}");
    assert!(err.contains("referer_hash_bucket_size"), "{err}");
}

#[test]
fn destination_rejects_dotdot_and_other_host() {
    assert!(destination_path("http://t/%2e%2e/x", Some("t")).is_err());
    assert!(destination_path("/a/../b", Some("t")).is_err());
    assert!(destination_path("http://evil.example/a", Some("t")).is_err());
    assert!(destination_path("file.txt", Some("t")).is_err());
    assert_eq!(
        destination_path("http://t/a.txt", Some("t")).unwrap(),
        "/a.txt"
    );
    assert_eq!(destination_path("/a.txt", Some("t")).unwrap(), "/a.txt");
}

#[test]
fn mp4_offset_uses_the_keyframe_inside_the_scan() {
    let file = sample_mp4();
    let plain = mp4_offset(&file, true, "1", false).unwrap();
    assert_eq!(&file[plain as usize..plain as usize + 4], b"BBBB");
    let key = mp4_offset(&file, true, "1", true).unwrap();
    assert_eq!(&file[key as usize..key as usize + 8], b"AAAABBBB");
    assert!(matches!(
        mp4_offset(&file, true, "nope", false),
        Err(Mp4Fail::Query)
    ));
    assert!(matches!(
        mp4_offset(&file, true, "9", false),
        Err(Mp4Fail::Past)
    ));
    let mut late = vec![0u8; 64];
    late[..4].copy_from_slice(&1000u32.to_be_bytes());
    late[4..8].copy_from_slice(b"free");
    assert!(matches!(
        mp4_offset(&late, false, "1", false),
        Err(Mp4Fail::File)
    ));
}

#[test]
fn dav_access_is_not_accepted_and_mp4_buffer_is_unknown() {
    let denied = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { dav_access user:rw; } } }\n",
    );
    assert!(denied.contains("dav_access"), "{denied}");
    assert!(denied.contains("ещё не принимается"), "{denied}");
    let rate = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { mp4_limit_rate on; } } }\n",
    );
    assert!(rate.contains("mp4_limit_rate"), "{rate}");
    assert!(rate.contains("ещё не принимается"), "{rate}");
    let unknown = load_err(
        "events { worker_connections 8; } http { mp4_buffer_size 512k; server { listen 127.0.0.1:9; root /tmp; } }\n",
    );
    assert!(unknown.contains("неизвестная директива"), "{unknown}");
    assert!(unknown.contains("mp4_buffer_size"), "{unknown}");
    let max = load_err(
        "events { worker_connections 8; } http { mp4_max_buffer_size 1m; server { listen 127.0.0.1:9; root /tmp; } }\n",
    );
    assert!(max.contains("неизвестная директива"), "{max}");
    assert!(max.contains("mp4_max_buffer_size"), "{max}");
}

#[tokio::test]
async fn put_get_respects_the_body_limit_and_the_jail() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    std::fs::create_dir(jail.join("only")).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "client_max_body_size 8; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ dav_methods PUT DELETE MKCOL COPY MOVE PROPFIND; min_delete_depth 1; }} location /full/ {{ dav_methods PUT; create_full_put_path on; }} location /only/ {{ dav_methods PUT; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;
    let created = ask(addr, &call("PUT", "/hello.txt", "", "hello")).await;
    assert!(created.contains("HTTP/1.1 201"), "{created}");
    let fetched = ask(addr, &get("/hello.txt", &[])).await;
    assert_eq!(body_of(&fetched), "hello");
    let too_big = ask(
        addr,
        &call("PUT", "/too.bin", "Content-Length: 9", "123456789"),
    )
    .await;
    assert!(too_big.contains("HTTP/1.1 413"), "{too_big}");
    assert!(!jail.join("too.bin").exists());
    let missing_len = ask(
        addr,
        "PUT /miss.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(missing_len.contains("HTTP/1.1 413"), "{missing_len}");
    assert!(!jail.join("miss.txt").exists());
    let escaped = ask(addr, &call("PUT", "/%2e%2e/escaped.txt", "", "no")).await;
    assert!(escaped.contains("HTTP/1.1 400"), "{escaped}");
    assert!(!dir.path().join("escaped.txt").exists());
    let orphan = ask(addr, &call("PUT", "/nope/a.txt", "", "a")).await;
    assert!(orphan.contains("HTTP/1.1 409"), "{orphan}");
    assert!(!jail.join("nope").exists());
    let nested = ask(addr, &call("PUT", "/full/sub/a.txt", "", "Z")).await;
    assert!(nested.contains("HTTP/1.1 201"), "{nested}");
    let nested_get = ask(addr, &get("/full/sub/a.txt", &[])).await;
    assert_eq!(body_of(&nested_get), "Z");
    assert!(jail.join("full").join("sub").join("a.txt").is_file());
    let only = ask(addr, &call("PUT", "/only/a.txt", "", "only")).await;
    assert!(only.contains("HTTP/1.1 201"), "{only}");
    let denied = ask(addr, &call("DELETE", "/only/a.txt", "", "")).await;
    assert!(denied.contains("HTTP/1.1 405"), "{denied}");
    let still = ask(addr, &get("/only/a.txt", &[])).await;
    assert_eq!(body_of(&still), "only");
    let post = ask(addr, &call("POST", "/hello.txt", "", "")).await;
    assert!(post.contains("HTTP/1.1 405"), "{post}");
    running.stop().await;
}

#[tokio::test]
async fn delete_copy_move_and_propfind_stay_in_the_jail() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ dav_methods PUT DELETE MKCOL COPY MOVE PROPFIND; min_delete_depth 1; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;
    let created = ask(addr, &call("PUT", "/hello.txt", "", "hello")).await;
    assert!(created.contains("HTTP/1.1 201"), "{created}");
    let made = ask(addr, &call("MKCOL", "/box", "", "")).await;
    assert!(made.contains("HTTP/1.1 201"), "{made}");
    let typed = ask(
        addr,
        &call("MKCOL", "/box/nope", "Content-Length: 4", "abcd"),
    )
    .await;
    assert!(typed.contains("HTTP/1.1 415"), "{typed}");
    assert!(!jail.join("box").join("nope").exists());
    let inner = ask(addr, &call("MKCOL", "/box/inner", "", "")).await;
    assert!(inner.contains("HTTP/1.1 201"), "{inner}");
    let shallow = ask(addr, &call("DELETE", "/box", "", "")).await;
    assert!(shallow.contains("HTTP/1.1 403"), "{shallow}");
    assert!(jail.join("box").is_dir());
    let deep = ask(addr, &call("DELETE", "/box/inner", "", "")).await;
    assert!(deep.contains("HTTP/1.1 204"), "{deep}");
    assert!(!jail.join("box").join("inner").exists());
    assert!(jail.join("box").is_dir());
    let outside = dir.path().join("outside.txt");
    for dest in [
        "http://t/../outside.txt",
        "/%2e%2e/outside.txt",
        "http://evil.example/outside.txt",
    ] {
        let copied = ask(
            addr,
            &call("COPY", "/hello.txt", &format!("Destination: {dest}"), ""),
        )
        .await;
        assert!(copied.contains("HTTP/1.1 400"), "{dest} {copied}");
        assert!(!outside.exists(), "{dest}");
        assert_eq!(std::fs::read(jail.join("hello.txt")).unwrap(), b"hello");
        let moved = ask(
            addr,
            &call("MOVE", "/hello.txt", &format!("Destination: {dest}"), ""),
        )
        .await;
        assert!(moved.contains("HTTP/1.1 400"), "{dest} {moved}");
        assert!(!outside.exists(), "{dest}");
        assert_eq!(std::fs::read(jail.join("hello.txt")).unwrap(), b"hello");
    }
    let copied = ask(
        addr,
        &call("COPY", "/hello.txt", "Destination: http://t/copied.txt", ""),
    )
    .await;
    assert!(copied.contains("HTTP/1.1 201"), "{copied}");
    assert_eq!(body_of(&ask(addr, &get("/copied.txt", &[])).await), "hello");
    assert_eq!(body_of(&ask(addr, &get("/hello.txt", &[])).await), "hello");
    let moved = ask(
        addr,
        &call("MOVE", "/copied.txt", "Destination: /moved.txt", ""),
    )
    .await;
    assert!(
        moved.contains("HTTP/1.1 201") || moved.contains("HTTP/1.1 204"),
        "{moved}"
    );
    assert_eq!(body_of(&ask(addr, &get("/moved.txt", &[])).await), "hello");
    assert!(ask(addr, &get("/copied.txt", &[]))
        .await
        .contains("HTTP/1.1 404"));
    let infinity = ask(
        addr,
        &call(
            "PROPFIND",
            "/",
            "Depth: infinity\r\nX-Bait: <script>UNIQUEBAIT",
            "",
        ),
    )
    .await;
    assert!(infinity.contains("HTTP/1.1 403"), "{infinity}");
    let page = body_of(&infinity);
    assert!(page.len() < 80, "{page}");
    assert!(!page.contains("UNIQUEBAIT"), "{page}");
    assert!(!page.contains("hello.txt"), "{page}");
    let listed = ask(
        addr,
        &call(
            "PROPFIND",
            "/",
            "Depth: 1\r\nX-Bait: <script>UNIQUEBAIT",
            "",
        ),
    )
    .await;
    assert!(listed.contains("HTTP/1.1 207"), "{listed}");
    let xml = body_of(&listed);
    assert!(xml.contains("hello.txt"), "{xml}");
    assert!(xml.contains(">5<"), "{xml}");
    assert!(!xml.contains("UNIQUEBAIT"), "{xml}");
    assert!(!xml.contains("<script>"), "{xml}");
    running.stop().await;
}

#[tokio::test]
async fn flv_start_returns_the_prefix_and_the_tail() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    let mut file = Vec::new();
    for index in 0..8192 {
        file.push(b'a' + (index % 26) as u8);
    }
    std::fs::write(jail.join("clip.flv"), &file).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!("server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ flv; }} }}"),
    );
    let running = Running::boot(dir.path()).await;
    let whole = ask_bytes(running.addr, &get("/clip.flv", &[])).await;
    let (_, whole_body) = split_raw(&whole);
    assert_eq!(whole_body, file.as_slice());
    let raw = ask_bytes(running.addr, &get("/clip.flv?start=8000", &[])).await;
    assert!(status_has(&raw, "200"), "{:?}", &raw[..80]);
    let (_, body) = split_raw(&raw);
    let mut expect = FLV_PREFIX.to_vec();
    expect.extend_from_slice(&file[8000..]);
    assert_eq!(body, expect.as_slice());
    assert_ne!(body.len(), file.len());
    let bad = ask_bytes(running.addr, &get("/clip.flv?start=abc", &[])).await;
    assert!(status_has(&bad, "400"));
    let past = ask_bytes(running.addr, &get("/clip.flv?start=9000", &[])).await;
    assert!(status_has(&past, "416"));
    running.stop().await;
}

#[tokio::test]
async fn mp4_start_streams_the_tail_and_misses_a_late_moov() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir_all(jail.join("seek")).unwrap();
    std::fs::create_dir_all(jail.join("key")).unwrap();
    std::fs::create_dir_all(jail.join("late")).unwrap();
    let movie = sample_mp4();
    std::fs::write(jail.join("seek").join("movie.mp4"), &movie).unwrap();
    std::fs::write(jail.join("key").join("movie.mp4"), &movie).unwrap();
    let free_size = (1 << 20) + 32;
    let mut late = vec![0u8; free_size];
    late[..4].copy_from_slice(&u32::try_from(free_size).unwrap().to_be_bytes());
    late[4..8].copy_from_slice(b"free");
    late.extend(moov_at(8));
    std::fs::write(jail.join("late").join("big.mp4"), &late).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location /seek/ {{ mp4; }} location /key/ {{ mp4; mp4_start_key_frame on; }} location /late/ {{ mp4; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let plain = ask_bytes(running.addr, &get("/seek/movie.mp4", &[])).await;
    let (_, plain_body) = split_raw(&plain);
    assert_eq!(plain_body, movie.as_slice());
    let tail = ask_bytes(running.addr, &get("/seek/movie.mp4?start=1", &[])).await;
    assert!(status_has(&tail, "200"), "{:?}", &tail[..40]);
    let (_, tail_body) = split_raw(&tail);
    assert_eq!(tail_body, b"BBBB");
    assert!(tail_body.len() < movie.len());
    let keyed = ask_bytes(running.addr, &get("/key/movie.mp4?start=1", &[])).await;
    let (_, keyed_body) = split_raw(&keyed);
    assert_eq!(keyed_body, b"AAAABBBB");
    let bad = ask_bytes(running.addr, &get("/seek/movie.mp4?start=abc", &[])).await;
    assert!(status_has(&bad, "400"));
    let past = ask_bytes(running.addr, &get("/seek/movie.mp4?start=9", &[])).await;
    assert!(status_has(&past, "416"));
    let missed = ask_bytes(running.addr, &get("/late/big.mp4?start=0", &[])).await;
    assert!(status_has(&missed, "500"), "{:?}", &missed[..80]);
    let (_, missed_body) = split_raw(&missed);
    assert!(missed_body.len() < 200, "{}", missed_body.len());
    running.stop().await;
}

fn noisy_png(width: u32, height: u32) -> Vec<u8> {
    use image::ImageEncoder;
    let count = usize::try_from(width).unwrap() * usize::try_from(height).unwrap() * 3;
    let mut pixels = vec![0u8; count];
    for (index, pixel) in pixels.iter_mut().enumerate() {
        *pixel = u8::try_from((index * 17) % 251).unwrap();
    }
    let mut out = Vec::new();
    image::codecs::png::PngEncoder::new(&mut out)
        .write_image(&pixels, width, height, image::ExtendedColorType::Rgb8)
        .unwrap();
    out
}

fn png_claim(width: u32, height: u32) -> Vec<u8> {
    let mut bytes = b"\x89PNG\r\n\x1a\n".to_vec();
    bytes.extend_from_slice(&13u32.to_be_bytes());
    bytes.extend_from_slice(b"IHDR");
    bytes.extend_from_slice(&width.to_be_bytes());
    bytes.extend_from_slice(&height.to_be_bytes());
    bytes.extend_from_slice(&[8, 2, 0, 0, 0]);
    bytes.extend_from_slice(&0u32.to_be_bytes());
    bytes
}

const NOTE_SHEET: &str = r#"<?xml version="1.0"?>
<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:output method="text"/>
  <xsl:template match="note"><xsl:value-of select="."/></xsl:template>
</xsl:stylesheet>
"#;

#[test]
fn huge_png_header_is_415_before_the_decoder_allocates() {
    let header = png_claim(10_000, 3_000);
    let err = filter_image(
        &header,
        ImageFilter::Resize {
            width: 8,
            height: 8,
        },
        75,
    )
    .unwrap_err();
    assert!(matches!(err, ImageFail::TooBig), "{err:?}");
    let png = noisy_png(32, 32);
    let jpeg = filter_image(
        &png,
        ImageFilter::Resize {
            width: 8,
            height: 8,
        },
        75,
    )
    .unwrap();
    let ImageOut::Bytes { content_type, body } = jpeg else {
        panic!("не jpeg");
    };
    assert_eq!(content_type, "image/jpeg");
    assert!(body.starts_with(&[0xFF, 0xD8]));
    assert!(body.len() < png.len());
}

#[test]
fn xslt_maps_one_element_and_refuses_outside_reads() {
    let dir = Path::new("styles");
    let doc = "<?xml version=\"1.0\"?><note>hello</note>";
    let out = transform_xml(dir, NOTE_SHEET, doc, &[]).unwrap();
    assert!(out.body.contains("hello"), "{}", out.body);
    let entity = r#"<?xml version="1.0"?>
<!DOCTYPE note [<!ENTITY secret SYSTEM "outside/secret.txt">]>
<note>&secret;</note>"#;
    assert!(matches!(
        transform_xml(dir, NOTE_SHEET, entity, &[]),
        Err(XsltFail::Outside)
    ));
    let pulled = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:template match="/"><xsl:value-of select="document('outside/secret.xml')"/></xsl:template>
</xsl:stylesheet>"#;
    assert!(matches!(
        transform_xml(dir, pulled, doc, &[]),
        Err(XsltFail::Outside)
    ));
    let included = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform">
  <xsl:include href="outside/evil.xsl"/>
</xsl:stylesheet>"#;
    assert!(matches!(
        transform_xml(dir, included, doc, &[]),
        Err(XsltFail::Outside)
    ));
}

#[test]
fn image_and_xslt_directives_fail_closed() {
    let huge = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { image_filter resize 4097 8; } } }\n",
    );
    assert!(huge.contains("image_filter"), "{huge}");
    let quality = load_err(
        "events { worker_connections 8; } http { image_filter_jpeg_quality 0; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(quality.contains("image_filter_jpeg_quality"), "{quality}");
    let placed = load_err(
        "events { worker_connections 8; } http { image_filter test; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(placed.contains("не в этом блоке"), "{placed}");
    let buffer = load_err(
        "events { worker_connections 8; } http { image_filter_buffer 1m; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(buffer.contains("неизвестная директива"), "{buffer}");
    assert!(buffer.contains("image_filter_buffer"), "{buffer}");
    for name in [
        "image_filter_interlace on",
        "image_filter_sharpen 10",
        "image_filter_transparency off",
        "image_filter_webp_quality 80",
    ] {
        let err = load_err(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {name}; }} }} }}\n"
        ));
        assert!(err.contains("ещё не принимается"), "{name}: {err}");
    }
    let entities = load_err(
        "events { worker_connections 8; } http { xml_external_entities on; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(
        entities.contains("xml_external_entities on не принимается"),
        "{entities}"
    );
    let xml_entities = load_err(
        "events { worker_connections 8; } http { xml_entities /tmp/a.dtd; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(
        xml_entities.contains("ещё не принимается"),
        "{xml_entities}"
    );
    let modified = load_err(
        "events { worker_connections 8; } http { xslt_last_modified on; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(modified.contains("ещё не принимается"), "{modified}");
    let dotdot = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xslt_stylesheet ../sheet.xsl; } } }\n",
    );
    assert!(dotdot.contains("xslt_stylesheet"), "{dotdot}");
    let url = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xslt_stylesheet http://127.0.0.1/a.xsl; } } }\n",
    );
    assert!(url.contains("xslt_stylesheet"), "{url}");
    let outside = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xslt_stylesheet C:/Windows/win.ini; } } }\n",
    );
    assert!(outside.contains("xslt_stylesheet"), "{outside}");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("sheet.xsl"), NOTE_SHEET).unwrap();
    let missing = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xslt_param who $missing; } } }\n",
    );
    assert!(missing.contains("ещё не принимается"), "{missing}");
    let sheet = slash(&dir.path().join("sheet.xsl"));
    let root = slash(dir.path());
    let text = format!(
        "events {{ worker_connections 8; }} http {{ xslt_last_modified off; xml_external_entities off; server {{ listen 127.0.0.1:9; root \"{root}\"; location / {{ xslt_stylesheet \"{sheet}\"; xslt_string_param who $uri; image_filter off; }} }} }}\n"
    );
    std::fs::write(dir.path().join("nginx.conf"), text).unwrap();
    crate::config::load(dir.path().join("nginx.conf")).unwrap();
}

#[tokio::test]
async fn image_filter_resizes_and_stops_at_the_body_limit() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir_all(jail.join("pic")).unwrap();
    std::fs::create_dir_all(jail.join("check")).unwrap();
    std::fs::create_dir_all(jail.join("measure")).unwrap();
    std::fs::create_dir_all(jail.join("plain")).unwrap();
    std::fs::create_dir_all(jail.join("wide")).unwrap();
    std::fs::create_dir_all(jail.join("fat")).unwrap();
    let png = noisy_png(64, 64);
    let limit = png.len() + 1;
    std::fs::write(jail.join("pic").join("dot.png"), &png).unwrap();
    std::fs::write(jail.join("check").join("dot.png"), &png).unwrap();
    std::fs::write(jail.join("check").join("note.txt"), b"hello").unwrap();
    let mut gif = b"GIF89a".to_vec();
    gif.extend_from_slice(&1u16.to_le_bytes());
    gif.extend_from_slice(&1u16.to_le_bytes());
    gif.extend_from_slice(&[0, 0, 0]);
    std::fs::write(jail.join("check").join("dot.gif"), &gif).unwrap();
    std::fs::write(jail.join("measure").join("dot.png"), &png).unwrap();
    std::fs::write(jail.join("plain").join("dot.png"), &png).unwrap();
    std::fs::write(jail.join("wide").join("dot.png"), png_claim(10_000, 3_000)).unwrap();
    std::fs::write(jail.join("fat").join("dot.png"), vec![0u8; limit + 64]).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "client_max_body_size {limit}; server {{ listen 127.0.0.1:0; root \"{root}\"; location /pic/ {{ image_filter resize 8 8; }} location /check/ {{ image_filter test; }} location /measure/ {{ image_filter size; }} location /plain/ {{ image_filter off; }} location /wide/ {{ image_filter size; }} location /fat/ {{ image_filter test; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let raw = ask_bytes(running.addr, &get("/pic/dot.png", &[])).await;
    assert!(status_has(&raw, "200"), "{:?}", &raw[..80]);
    let (head, body) = split_raw(&raw);
    let head = String::from_utf8_lossy(head);
    assert!(head.to_ascii_lowercase().contains("image/jpeg"), "{head}");
    assert!(
        body.starts_with(&[0xFF, 0xD8]),
        "{:?}",
        &body[..body.len().min(8)]
    );
    assert!(body.len() < png.len(), "{} >= {}", body.len(), png.len());
    let ok = ask_bytes(running.addr, &get("/check/dot.png", &[])).await;
    assert!(status_has(&ok, "204"), "{:?}", &ok[..40]);
    let gif_ok = ask_bytes(running.addr, &get("/check/dot.gif", &[])).await;
    assert!(status_has(&gif_ok, "204"), "{:?}", &gif_ok[..40]);
    let text = ask_bytes(running.addr, &get("/check/note.txt", &[])).await;
    assert!(status_has(&text, "415"), "{:?}", &text[..40]);
    let size = ask(running.addr, &get("/measure/dot.png", &[])).await;
    assert!(size.contains("200"), "{size}");
    assert!(
        body_of(&size).contains("{\"width\":64,\"height\":64}"),
        "{size}"
    );
    let plain = ask_bytes(running.addr, &get("/plain/dot.png", &[])).await;
    let (_, plain_body) = split_raw(&plain);
    assert_eq!(plain_body, png.as_slice());
    let wide = ask_bytes(running.addr, &get("/wide/dot.png", &[])).await;
    assert!(status_has(&wide, "415"), "{:?}", &wide[..40]);
    let fat = ask_bytes(running.addr, &get("/fat/dot.png", &[])).await;
    assert!(status_has(&fat, "413"), "{:?}", &fat[..40]);
    running.stop().await;
}

#[tokio::test]
async fn xslt_transforms_and_does_not_read_outside() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir_all(jail.join("note")).unwrap();
    std::fs::create_dir_all(jail.join("entity")).unwrap();
    std::fs::create_dir_all(jail.join("pull")).unwrap();
    std::fs::create_dir_all(jail.join("incl")).unwrap();
    std::fs::create_dir_all(jail.join("bulk")).unwrap();
    let outside = dir.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let marker = "SECRET-MARKER";
    std::fs::write(outside.join("secret.txt"), marker).unwrap();
    std::fs::write(
        outside.join("secret.xml"),
        format!("<secret>{marker}</secret>"),
    )
    .unwrap();
    std::fs::write(
        outside.join("evil.xsl"),
        format!(
            "<xsl:stylesheet version=\"1.0\" xmlns:xsl=\"http://www.w3.org/1999/XSL/Transform\"><xsl:template match=\"/\">{marker}</xsl:template></xsl:stylesheet>"
        ),
    )
    .unwrap();
    std::fs::write(dir.path().join("sheet.xsl"), NOTE_SHEET).unwrap();
    std::fs::write(
        dir.path().join("pull.xsl"),
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><xsl:value-of select="document('outside/secret.xml')"/></xsl:template></xsl:stylesheet>"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("incl.xsl"),
        r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:include href="outside/evil.xsl"/></xsl:stylesheet>"#,
    )
    .unwrap();
    std::fs::write(
        jail.join("note").join("page.xml"),
        b"<?xml version=\"1.0\"?><note>hello</note>",
    )
    .unwrap();
    let entity = b"<?xml version=\"1.0\"?>\n<!DOCTYPE note [<!ENTITY secret SYSTEM \"outside/secret.txt\">]>\n<note>&secret;</note>";
    std::fs::write(jail.join("entity").join("page.xml"), entity).unwrap();
    std::fs::write(jail.join("pull").join("page.xml"), b"<note>hello</note>").unwrap();
    std::fs::write(jail.join("incl").join("page.xml"), b"<note>hello</note>").unwrap();
    std::fs::write(jail.join("bulk").join("page.xml"), vec![b'x'; 400]).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "client_max_body_size 256; server {{ listen 127.0.0.1:0; root \"{root}\"; location /note/ {{ xslt_stylesheet sheet.xsl; }} location /entity/ {{ xslt_stylesheet sheet.xsl; }} location /pull/ {{ xslt_stylesheet pull.xsl; }} location /incl/ {{ xslt_stylesheet incl.xsl; }} location /bulk/ {{ xslt_stylesheet sheet.xsl; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let good = ask(running.addr, &get("/note/page.xml", &[])).await;
    assert!(good.contains("200"), "{good}");
    assert!(body_of(&good).contains("hello"), "{good}");
    assert!(!body_of(&good).contains(marker), "{good}");
    let entity_raw = ask(running.addr, &get("/entity/page.xml", &[])).await;
    assert!(entity_raw.contains("500"), "{entity_raw}");
    assert!(!entity_raw.contains(marker), "{entity_raw}");
    let pull = ask(running.addr, &get("/pull/page.xml", &[])).await;
    assert!(pull.contains("500"), "{pull}");
    assert!(!pull.contains(marker), "{pull}");
    let incl = ask(running.addr, &get("/incl/page.xml", &[])).await;
    assert!(incl.contains("500"), "{incl}");
    assert!(!incl.contains(marker), "{incl}");
    let bulk = ask(running.addr, &get("/bulk/page.xml", &[])).await;
    assert!(bulk.contains("413"), "{bulk}");
    let again = ask(running.addr, &get("/note/page.xml", &[])).await;
    assert!(again.contains("200"), "{again}");
    assert!(body_of(&again).contains("hello"), "{again}");
    running.stop().await;
}

#[tokio::test]
async fn geoip_resolves_a_known_address_and_leaves_unknown_empty() {
    let known = std::net::Ipv4Addr::new(10, 1, 2, 3);
    let country_bytes = country_mmdb(known, "FI");
    let reader = maxminddb::Reader::from_source(country_bytes.clone()).unwrap();
    let hit = reader.lookup(std::net::IpAddr::from(known)).unwrap();
    assert!(hit.has_data());
    let miss = reader
        .lookup("198.51.100.9".parse::<std::net::IpAddr>().unwrap())
        .unwrap();
    assert!(!miss.has_data());
    let dir = tempfile::tempdir().unwrap();
    let country = dir.path().join("country.mmdb");
    let city = dir.path().join("city.mmdb");
    std::fs::write(&country, country_bytes).unwrap();
    std::fs::write(&city, city_mmdb(known, "Helsinki")).unwrap();
    let root = slash(dir.path());
    let country_path = slash(&country);
    let city_path = slash(&city);
    write_conf(
        dir.path(),
        &format!(
            "geoip_country \"{country_path}\"; geoip_city \"{city_path}\"; server {{ listen 127.0.0.1:0; root \"{root}\"; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; location / {{ return 200 $geoip_country_code; }} location /city {{ return 200 $geoip_city; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let found = ask(running.addr, &get("/", &["X-Real-IP: 10.1.2.3"])).await;
    assert_eq!(body_of(&found), "FI", "{found}");
    let named = ask(running.addr, &get("/city", &["X-Real-IP: 10.1.2.3"])).await;
    assert_eq!(body_of(&named), "Helsinki", "{named}");
    let unknown = ask(running.addr, &get("/", &["X-Real-IP: 198.51.100.9"])).await;
    assert_eq!(body_of(&unknown), "", "{unknown}");
    running.stop().await;
    write_conf(
        dir.path(),
        &format!(
            "geoip_country \"{country_path}\"; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 $geoip_country_code; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let ignored = ask(running.addr, &get("/", &["X-Real-IP: 10.1.2.3"])).await;
    assert_eq!(body_of(&ignored), "", "{ignored}");
    running.stop().await;
}

#[test]
fn geoip_url_and_bad_file_and_otel_context_do_not_start() {
    let dir = tempfile::tempdir().unwrap();
    let root = slash(dir.path());
    write_conf(
        dir.path(),
        &format!(
            "geoip_country http://example.com/a.mmdb; server {{ listen 127.0.0.1:9; root \"{root}\"; }}"
        ),
    );
    let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
    assert!(err.to_string().contains("путь"), "{err}");
    let plain = dir.path().join("plain.dat");
    std::fs::write(&plain, b"not-a-database").unwrap();
    let path = slash(&plain);
    write_conf(
        dir.path(),
        &format!("geoip_country \"{path}\"; server {{ listen 127.0.0.1:9; root \"{root}\"; }}"),
    );
    let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
    assert!(err.to_string().contains("нужен файл mmdb"), "{err}");
    write_conf(
        dir.path(),
        &format!("otel_trace_context propagate; server {{ listen 127.0.0.1:9; root \"{root}\"; }}"),
    );
    let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
    assert!(err.to_string().contains("ещё не принимается"), "{err}");
    std::fs::write(
        dir.path().join("nginx.conf"),
        "events { worker_connections 8; } stream { geoip_country a.mmdb; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; } }\n",
    )
    .unwrap();
    let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
    assert!(err.to_string().contains("ещё не принимается"), "{err}");
}

#[tokio::test]
async fn otel_on_posts_status_without_authorization_or_body() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (tx, mut rx) = tokio::sync::mpsc::channel(2);
    tokio::spawn(async move {
        let mut first = true;
        loop {
            let wait = if first {
                Duration::from_secs(2)
            } else {
                Duration::from_millis(250)
            };
            first = false;
            let next = timeout(wait, listener.accept()).await;
            let Ok(Ok((mut socket, _))) = next else {
                break;
            };
            let body = read_posted(&mut socket).await;
            let _ = tx.send(body).await;
            let _ = socket
                .write_all(
                    b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                )
                .await;
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let root = slash(dir.path());
    write_conf(
        dir.path(),
        &format!(
            "otel_trace on; otel_exporter {{ endpoint http://127.0.0.1:{port}/v1/traces; }} server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 ok; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let request = "POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nAuthorization: Bearer AUTHTOKEN-9f3c\r\nContent-Length: 14\r\n\r\nBODYTOKEN-9f3c";
    let response = ask(running.addr, request).await;
    assert!(response.contains("200"), "{response}");
    let posted = timeout(Duration::from_secs(2), rx.recv())
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&posted);
    let value: serde_json::Value = serde_json::from_slice(&posted).unwrap();
    assert_eq!(value["status"], 200, "{text}");
    assert!(!text.contains("AUTHTOKEN-9f3c"), "{text}");
    assert!(!text.contains("BODYTOKEN-9f3c"), "{text}");
    if let Ok(Some(extra)) = timeout(Duration::from_millis(600), rx.recv()).await {
        panic!("второй POST {extra:?}");
    }
    running.stop().await;
}

#[tokio::test]
async fn otel_off_performs_no_post() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let root = slash(dir.path());
    write_conf(
        dir.path(),
        &format!(
            "otel_trace off; otel_exporter {{ endpoint http://127.0.0.1:{port}/v1/traces; }} server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 ok; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let response = ask(running.addr, &get("/", &[])).await;
    assert!(response.contains("200"), "{response}");
    let accepted = timeout(Duration::from_millis(400), listener.accept()).await;
    assert!(accepted.is_err(), "otel_trace off отправил POST");
    running.stop().await;
}

async fn read_posted(socket: &mut TcpStream) -> Vec<u8> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = socket.read(&mut tmp).await.unwrap();
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(end) = buf.windows(4).position(|item| item == b"\r\n\r\n") {
            let headers = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
            let mut length = 0usize;
            for line in headers.lines() {
                if let Some(value) = line.strip_prefix("content-length:") {
                    length = value.trim().parse().unwrap_or(0);
                }
            }
            let start = end + 4;
            if buf.len() >= start + length {
                return buf[start..start + length].to_vec();
            }
        }
    }
    buf
}

struct MmdbNode {
    left: u32,
    right: u32,
}

fn country_mmdb(ip: std::net::Ipv4Addr, code: &str) -> Vec<u8> {
    let mut record = Vec::new();
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "country");
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "iso_code");
    mmdb_string(&mut record, code);
    mmdb_file(&[(ip, record)], "GeoIP2-Country")
}

fn city_mmdb(ip: std::net::Ipv4Addr, name: &str) -> Vec<u8> {
    let mut record = Vec::new();
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "city");
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "names");
    mmdb_size(&mut record, 7, 1);
    mmdb_string(&mut record, "en");
    mmdb_string(&mut record, name);
    mmdb_file(&[(ip, record)], "GeoIP2-City")
}

fn mmdb_file(rows: &[(std::net::Ipv4Addr, Vec<u8>)], database_type: &str) -> Vec<u8> {
    let mut data = Vec::new();
    let mut leaves = Vec::new();
    for (ip, record) in rows {
        leaves.push((u32::from(*ip), data.len() as u32));
        data.extend_from_slice(record);
    }
    let mut nodes = vec![MmdbNode {
        left: u32::MAX,
        right: u32::MAX,
    }];
    for (ip, offset) in leaves {
        mmdb_insert(&mut nodes, ip, offset);
    }
    let node_count = nodes.len() as u32;
    for node in &mut nodes {
        mmdb_fix(&mut node.left, node_count);
        mmdb_fix(&mut node.right, node_count);
    }
    let mut file = Vec::new();
    for node in &nodes {
        mmdb_u24(&mut file, node.left);
        mmdb_u24(&mut file, node.right);
    }
    file.extend(std::iter::repeat_n(0u8, 16));
    file.extend_from_slice(&data);
    file.extend_from_slice(&[0xab, 0xcd, 0xef]);
    file.extend_from_slice(b"MaxMind.com");
    let mut meta = Vec::new();
    mmdb_size(&mut meta, 7, 9);
    mmdb_string(&mut meta, "node_count");
    mmdb_uint(&mut meta, 6, u64::from(node_count));
    mmdb_string(&mut meta, "record_size");
    mmdb_uint(&mut meta, 5, 24);
    mmdb_string(&mut meta, "ip_version");
    mmdb_uint(&mut meta, 5, 4);
    mmdb_string(&mut meta, "database_type");
    mmdb_string(&mut meta, database_type);
    mmdb_string(&mut meta, "languages");
    mmdb_size(&mut meta, 11, 1);
    mmdb_string(&mut meta, "en");
    mmdb_string(&mut meta, "binary_format_major_version");
    mmdb_uint(&mut meta, 5, 2);
    mmdb_string(&mut meta, "binary_format_minor_version");
    mmdb_uint(&mut meta, 5, 0);
    mmdb_string(&mut meta, "build_epoch");
    mmdb_uint(&mut meta, 9, 1_700_000_000);
    mmdb_string(&mut meta, "description");
    mmdb_size(&mut meta, 7, 1);
    mmdb_string(&mut meta, "en");
    mmdb_string(&mut meta, "test");
    file.extend_from_slice(&meta);
    file
}

fn mmdb_insert(nodes: &mut Vec<MmdbNode>, ip: u32, offset: u32) {
    let mut index = 0usize;
    for bit in (0..32).rev() {
        let right = (ip >> bit) & 1 == 1;
        if bit == 0 {
            let pointer = (1 << 31) | offset;
            if right {
                nodes[index].right = pointer;
            } else {
                nodes[index].left = pointer;
            }
            return;
        }
        let child = if right {
            nodes[index].right
        } else {
            nodes[index].left
        };
        if child == u32::MAX {
            let next = nodes.len();
            nodes.push(MmdbNode {
                left: u32::MAX,
                right: u32::MAX,
            });
            if right {
                nodes[index].right = next as u32;
            } else {
                nodes[index].left = next as u32;
            }
            index = next;
        } else {
            index = child as usize;
        }
    }
}

fn mmdb_fix(slot: &mut u32, node_count: u32) {
    if *slot == u32::MAX {
        *slot = node_count;
    } else if *slot & (1 << 31) != 0 {
        let offset = *slot & !(1 << 31);
        *slot = node_count + 16 + offset;
    }
}

fn mmdb_u24(out: &mut Vec<u8>, value: u32) {
    out.push((value >> 16) as u8);
    out.push((value >> 8) as u8);
    out.push(value as u8);
}

fn mmdb_size(out: &mut Vec<u8>, type_id: u8, size: usize) {
    let stored = if type_id < 8 { type_id } else { 0 };
    if size < 29 {
        out.push((stored << 5) | size as u8);
    } else {
        out.push((stored << 5) | 29);
    }
    if type_id >= 8 {
        out.push(type_id - 7);
    }
    if size >= 29 {
        out.push((size - 29) as u8);
    }
}

fn mmdb_string(out: &mut Vec<u8>, text: &str) {
    mmdb_size(out, 2, text.len());
    out.extend_from_slice(text.as_bytes());
}

fn mmdb_uint(out: &mut Vec<u8>, type_id: u8, value: u64) {
    if value == 0 {
        mmdb_size(out, type_id, 0);
        return;
    }
    let bytes = value.to_be_bytes();
    let start = bytes.iter().position(|byte| *byte != 0).unwrap();
    mmdb_size(out, type_id, bytes.len() - start);
    out.extend_from_slice(&bytes[start..]);
}

fn extra_trace_attr<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a trace::AttributeValue> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .map(|attribute| &attribute.value)
}

fn extra_trace_i64(span: &trace::SpanData, key: &str) -> Option<i64> {
    match extra_trace_attr(span, key) {
        Some(trace::AttributeValue::Int(value)) => Some(*value),
        _ => None,
    }
}

fn extra_trace_bool(span: &trace::SpanData, key: &str) -> Option<bool> {
    match extra_trace_attr(span, key) {
        Some(trace::AttributeValue::Bool(value)) => Some(*value),
        _ => None,
    }
}

fn extra_trace_str<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
    match extra_trace_attr(span, key) {
        Some(trace::AttributeValue::Str(value)) => Some(value.as_str()),
        _ => None,
    }
}

fn extra_trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
    capture
        .lock()
        .unwrap()
        .iter()
        .flat_map(|batch| batch.spans.iter().cloned())
        .collect()
}

#[tokio::test]
async fn trace_image_filter_spans_survive_spawn_blocking_and_disabled() {
    let plain = filter_image_blocking(b"plain".to_vec(), ImageFilter::Test, 75)
        .await
        .unwrap();
    assert!(matches!(plain, Err(ImageFail::NotImage)));

    let png = noisy_png(32, 32);
    let (root, capture) = trace::build_test_root("http.request", 601, None, true, 1_000, 16);
    let context = root.context();
    let root_id = context.span_id;
    let len = png.len();
    let outcome = trace::in_context(context, async move {
        filter_image_blocking(
            png,
            ImageFilter::Resize {
                width: 8,
                height: 8,
            },
            75,
        )
        .await
    })
    .await
    .unwrap()
    .unwrap();
    let ImageOut::Bytes { body, .. } = outcome else {
        panic!("ожидался JPEG");
    };
    root.finish_with("complete");
    let spans = extra_trace_spans(&capture);
    let span = spans
        .iter()
        .find(|span| span.name == "http.image_filter")
        .unwrap();
    assert_eq!(span.parent_span_id, Some(root_id));
    assert_eq!(span.outcome, "complete");
    assert_eq!(extra_trace_str(span, "operation"), Some("resize"));
    assert_eq!(extra_trace_i64(span, "in_bytes"), Some(len as i64));
    assert_eq!(extra_trace_i64(span, "out_bytes"), Some(body.len() as i64));
    assert_eq!(extra_trace_bool(span, "error"), None);

    let (root, capture) = trace::build_test_root("http.request", 603, None, true, 1_000, 16);
    let context = root.context();
    let bad = b"CANARY_IMAGE_PAYLOAD_NOT_AN_IMAGE".to_vec();
    let bad_len = bad.len();
    let huge = png_claim(10_000, 3_000);
    let huge_len = huge.len();
    let (first, second) = trace::in_context(context, async move {
        let first = filter_image_blocking(bad, ImageFilter::Size, 75)
            .await
            .unwrap();
        let second = filter_image_blocking(
            huge,
            ImageFilter::Resize {
                width: 8,
                height: 8,
            },
            75,
        )
        .await
        .unwrap();
        (first, second)
    })
    .await;
    assert!(matches!(first, Err(ImageFail::NotImage)));
    assert!(matches!(second, Err(ImageFail::TooBig)));
    root.finish_with("complete");
    let spans = extra_trace_spans(&capture);
    let images: Vec<&trace::SpanData> = spans
        .iter()
        .filter(|span| span.name == "http.image_filter")
        .collect();
    assert_eq!(images.len(), 2);
    let not_image = images
        .iter()
        .find(|span| extra_trace_str(span, "error.kind") == Some("not_image"))
        .unwrap();
    assert_eq!(not_image.outcome, "error");
    assert_eq!(extra_trace_bool(not_image, "error"), Some(true));
    assert_eq!(extra_trace_str(not_image, "operation"), Some("size"));
    assert_eq!(extra_trace_i64(not_image, "in_bytes"), Some(bad_len as i64));
    assert_eq!(extra_trace_i64(not_image, "out_bytes"), Some(0));
    let too_big = images
        .iter()
        .find(|span| extra_trace_str(span, "error.kind") == Some("too_big"))
        .unwrap();
    assert_eq!(too_big.outcome, "error");
    assert_eq!(extra_trace_bool(too_big, "error"), Some(true));
    assert_eq!(extra_trace_str(too_big, "operation"), Some("resize"));
    assert_eq!(extra_trace_i64(too_big, "in_bytes"), Some(huge_len as i64));
    assert_eq!(extra_trace_i64(too_big, "out_bytes"), Some(0));
    let dumped = format!("{spans:?}");
    assert!(!dumped.contains("CANARY_IMAGE_PAYLOAD_NOT_AN_IMAGE"));
}

#[tokio::test]
async fn trace_xslt_spans_count_sizes_without_xml_or_param_values() {
    let plain = transform_xml_blocking(
        PathBuf::from("styles"),
        NOTE_SHEET.to_string(),
        "<?xml version=\"1.0\"?><note>hi</note>".to_string(),
        Vec::new(),
    )
    .await
    .unwrap()
    .unwrap();
    assert!(plain.body.contains("hi"));

    let doc = "<?xml version=\"1.0\"?><note>SECRET_XML_PAYLOAD</note>".to_string();
    let params = vec![(
        "SECRET_PARAM_NAME".to_string(),
        "SECRET_PARAM_VALUE".to_string(),
    )];
    let (root, capture) = trace::build_test_root("http.request", 602, None, true, 1_000, 16);
    let context = root.context();
    let root_id = context.span_id;
    let doc_len = doc.len();
    let sheet_len = NOTE_SHEET.len();
    let out = trace::in_context(context, async move {
        transform_xml_blocking(PathBuf::from("styles"), NOTE_SHEET.to_string(), doc, params).await
    })
    .await
    .unwrap()
    .unwrap();
    let out_len = out.body.len();
    root.finish_with("complete");
    let spans = extra_trace_spans(&capture);
    let span = spans
        .iter()
        .find(|span| span.name == "http.xslt_transform")
        .unwrap();
    assert_eq!(span.parent_span_id, Some(root_id));
    assert_eq!(span.outcome, "complete");
    assert_eq!(extra_trace_i64(span, "in_bytes"), Some(doc_len as i64));
    assert_eq!(
        extra_trace_i64(span, "stylesheet_bytes"),
        Some(sheet_len as i64)
    );
    assert_eq!(extra_trace_i64(span, "params_count"), Some(1));
    assert_eq!(extra_trace_i64(span, "out_bytes"), Some(out_len as i64));
    let dumped = format!("{spans:?}");
    for needle in [
        "SECRET_XML_PAYLOAD",
        "SECRET_PARAM_NAME",
        "SECRET_PARAM_VALUE",
        "styles/",
        "styles\\",
    ] {
        assert!(
            !dumped.contains(needle),
            "атрибуты XSLT спана утекли {needle}: {dumped}"
        );
    }

    let entity = r#"<?xml version="1.0"?><!DOCTYPE note [<!ENTITY secret SYSTEM "SECRET_PATH_CANARY">]><note>&secret;</note>"#.to_string();
    let bad_sheet = "<not-a-stylesheet/>".to_string();
    let (root, capture) = trace::build_test_root("http.request", 604, None, true, 1_000, 16);
    let context = root.context();
    let entity_len = entity.len();
    let (first, second) = trace::in_context(context, async move {
        let first = transform_xml_blocking(
            PathBuf::from("SECRET_DIR_CANARY"),
            NOTE_SHEET.to_string(),
            entity,
            Vec::new(),
        )
        .await
        .unwrap();
        let second = transform_xml_blocking(
            PathBuf::from("."),
            bad_sheet,
            "<?xml version=\"1.0\"?><note>x</note>".to_string(),
            Vec::new(),
        )
        .await
        .unwrap();
        (first, second)
    })
    .await;
    assert!(matches!(first, Err(XsltFail::Outside)));
    assert!(matches!(second, Err(XsltFail::Bad)));
    root.finish_with("complete");
    let spans = extra_trace_spans(&capture);
    let errors: Vec<&trace::SpanData> = spans
        .iter()
        .filter(|span| span.name == "http.xslt_transform")
        .collect();
    assert_eq!(errors.len(), 2);
    let outside = errors
        .iter()
        .find(|span| extra_trace_str(span, "error.kind") == Some("outside"))
        .unwrap();
    assert_eq!(outside.outcome, "error");
    assert_eq!(extra_trace_bool(outside, "error"), Some(true));
    assert_eq!(
        extra_trace_i64(outside, "in_bytes"),
        Some(entity_len as i64)
    );
    assert_eq!(extra_trace_i64(outside, "out_bytes"), Some(0));
    let bad = errors
        .iter()
        .find(|span| extra_trace_str(span, "error.kind") == Some("bad"))
        .unwrap();
    assert_eq!(bad.outcome, "error");
    assert_eq!(extra_trace_i64(bad, "out_bytes"), Some(0));
    let dumped = format!("{spans:?}");
    for needle in [
        "SECRET_PATH_CANARY",
        "SECRET_DIR_CANARY",
        "not-a-stylesheet",
        "<note>",
    ] {
        assert!(
            !dumped.contains(needle),
            "атрибуты XSLT спана утекли {needle}: {dumped}"
        );
    }
}
