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
        hosts: vec![RefererHost {
            pattern: "example.com".to_string(),
            path: None,
        }],
        ..Referers::default()
    };
    assert!(referer_allows(&rules, None));
    assert!(!referer_allows(&rules, Some("http://evil.test/x")));
    assert!(referer_allows(&rules, Some("http://example.com/a")));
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

fn header_block(raw: &[u8]) -> String {
    String::from_utf8_lossy(split_raw(raw).0).to_ascii_lowercase()
}

fn base64_standard(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let first = u32::from(chunk[0]) << 16;
        let second = chunk.get(1).map_or(0, |byte| u32::from(*byte) << 8);
        let third = chunk.get(2).map_or(0, |byte| u32::from(*byte));
        let value = first | second | third;
        out.push(TABLE[((value >> 18) & 63) as usize] as char);
        out.push(TABLE[((value >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((value >> 6) & 63) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(value & 63) as usize] as char
        } else {
            '='
        });
    }
    out
}

#[test]
fn referer_matching_follows_nginx_forms() {
    let exact = Referers {
        hosts: vec![RefererHost {
            pattern: "example.com".to_string(),
            path: None,
        }],
        ..Referers::default()
    };
    assert!(referer_allows(&exact, Some("http://example.com/x")));
    assert!(referer_allows(&exact, Some("HTTPS://EXAMPLE.COM:8443/x")));
    assert!(!referer_allows(&exact, Some("http://user@example.com/x")));
    assert!(!referer_allows(&exact, Some("http://example.com.evil/x")));
    assert!(!referer_allows(&exact, Some("//example.com/x")));
    assert!(!referer_allows(&exact, None));
    // В nginx значение короче "http://i.ru" не считается схемой.
    assert!(!referer_allows(&exact, Some("http://x")));
    let blocked = Referers {
        blocked: true,
        hosts: vec![RefererHost {
            pattern: "example.com".to_string(),
            path: None,
        }],
        ..Referers::default()
    };
    assert!(referer_allows(&blocked, Some("http://x")));
    assert!(referer_allows(&blocked, Some("ftp://example.com/x")));
    assert!(referer_allows(&blocked, Some("not a url")));
    assert!(!referer_allows(&blocked, Some("http://evil.test/x")));
    let none = Referers {
        none: true,
        hosts: vec![RefererHost {
            pattern: "example.com".to_string(),
            path: None,
        }],
        ..Referers::default()
    };
    assert!(referer_allows(&none, None));
    assert!(!referer_allows(&none, Some("mailto:x@y")));
    // Пустой набор правил nginx считает valid для любого referer'а.
    assert!(referer_allows(&Referers::default(), None));
    assert!(referer_allows(&Referers::default(), Some("anything")));
}

#[test]
fn referer_matching_wildcards_paths_server_names_and_regex() {
    let hosts = |pattern: &str, path: Option<&str>| Referers {
        hosts: vec![RefererHost {
            pattern: pattern.to_string(),
            path: path.map(str::to_string),
        }],
        ..Referers::default()
    };
    let star = hosts("*.example.com", None);
    assert!(referer_allows(&star, Some("http://a.example.com/x")));
    assert!(referer_allows(&star, Some("http://deep.a.example.com/x")));
    assert!(!referer_allows(&star, Some("http://example.com/x")));
    let dot = hosts(".example.com", None);
    assert!(referer_allows(&dot, Some("http://example.com/x")));
    assert!(referer_allows(&dot, Some("http://a.example.com/x")));
    assert!(!referer_allows(&dot, Some("http://badexample.com/x")));
    let tail = hosts("example.*", None);
    assert!(referer_allows(&tail, Some("http://example.com/x")));
    assert!(referer_allows(&tail, Some("http://example.co.uk/x")));
    assert!(!referer_allows(&tail, Some("http://badexample.com/x")));
    assert!(!referer_allows(&tail, Some("http://example/x")));

    let path = hosts("example.com", Some("/ok"));
    assert!(referer_allows(&path, Some("http://example.com/ok")));
    assert!(referer_allows(&path, Some("http://example.com/ok/x")));
    assert!(referer_allows(&path, Some("http://example.com/okay")));
    assert!(referer_allows(&path, Some("http://example.com:8080/ok/x")));
    assert!(!referer_allows(&path, Some("http://example.com/bad")));
    assert!(!referer_allows(&path, Some("http://example.com")));
    assert!(!referer_allows(&path, Some("http://example.com/OK")));

    let names = Referers {
        server_names: true,
        server_names_values: vec!["t".to_string(), ".wild.test".to_string()],
        ..Referers::default()
    };
    // С коротким "http://t/x" (10 байт) nginx не распознаёт схему вовсе.
    assert!(!referer_allows(&names, Some("http://t/x")));
    assert!(referer_allows(&names, Some("http://t/xx")));
    assert!(referer_allows(&names, Some("http://a.wild.test/x")));
    assert!(referer_allows(&names, Some("http://wild.test/x")));
    assert!(!referer_allows(&names, Some("http://evil.test/x")));

    let regex = Referers {
        regex: vec![RefererRegex {
            pattern: "^re[.]test(/|$)".to_string(),
            compiled: regex::bytes::RegexBuilder::new("^re[.]test(/|$)")
                .case_insensitive(true)
                .build()
                .unwrap(),
        }],
        ..Referers::default()
    };
    assert!(referer_allows(&regex, Some("http://RE.TEST/x")));
    assert!(!referer_allows(
        &regex,
        Some("http://other.test/?next=re.test")
    ));
    assert!(!referer_allows(&regex, None));
}

#[test]
fn browser_masks_versions_and_values_follow_nginx() {
    use super::browser::BrowserClass;
    let draft = BrowserDraft {
        modern_set: true,
        modern: vec![
            ModernBrowser {
                browser: BrowserName::Msie,
                version: parse_version_arg("7.0").unwrap(),
            },
            ModernBrowser {
                browser: BrowserName::Gecko,
                version: parse_version_arg("1.9").unwrap(),
            },
            ModernBrowser {
                browser: BrowserName::Safari,
                version: parse_version_arg("500").unwrap(),
            },
            ModernBrowser {
                browser: BrowserName::Konqueror,
                version: parse_version_arg("3.4").unwrap(),
            },
        ],
        ..BrowserDraft::default()
    };
    let browser = draft.resolve(&Browser::default());
    assert_eq!(browser.modern[0].browser, BrowserName::Opera);
    assert_eq!(browser.modern[0].version, 4_001_000_000);
    let class = |ua: &str| browser.class(Some(ua.as_bytes()));
    assert_eq!(
        class("Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)"),
        BrowserClass::Modern
    );
    assert_eq!(
        class("Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)"),
        BrowserClass::Ancient
    );
    assert_eq!(
        class("Mozilla/4.0 (compatible; MSIE 10.0; Windows NT 6.2)"),
        BrowserClass::Modern
    );
    assert_eq!(
        class("Mozilla/5.0 (Windows; U; Windows NT 5.1; ru-RU; rv:1.9) Gecko/20090605"),
        BrowserClass::Modern
    );
    assert_eq!(
        class("Mozilla/5.0 (Windows; U; Windows NT 5.1; ru-RU; rv:1.8.1) Gecko/20061010"),
        BrowserClass::Ancient
    );
    assert_eq!(
        class("Mozilla/5.0 (Macintosh; U; PPC Mac OS X; en) AppleWebKit/418.8 (KHTML, like Gecko) Safari/500"),
        BrowserClass::Modern
    );
    assert_eq!(
        class("Mozilla/5.0 (Macintosh; U; PPC Mac OS X; en) AppleWebKit/418.8 (KHTML, like Gecko) Safari/499"),
        BrowserClass::Ancient
    );
    assert_eq!(
        class("Mozilla/5.0 (compatible; Konqueror/3.5; FreeBSD) KHTML/3.5.1"),
        BrowserClass::Modern
    );
    assert_eq!(
        class("Mozilla/5.0 (compatible; Konqueror/3.3; FreeBSD) KHTML/3.3.1"),
        BrowserClass::Ancient
    );
    // Opera ищется первой и не считается современной из-за MSIE в UA:
    // при отсутствии явной Opera nginx добавляет её с недостижимой версией.
    assert_eq!(
        class("Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 6.1) Opera 9.0"),
        BrowserClass::Ancient
    );
    assert_eq!(class("Opera/12.0 (Windows NT 6.1)"), BrowserClass::Ancient);
    assert_eq!(browser.modern_browser(Some(b"curl/8.0")), "");
    assert_eq!(browser.ancient_browser(Some(b"curl/8.0")), "1");
    assert_eq!(browser.modern_browser(None), "");
    assert_eq!(browser.ancient_browser(None), "1");

    let unlisted = BrowserDraft {
        modern_set: true,
        modern_unlisted: true,
        ancient_set: true,
        ancient: vec!["Old".to_string()],
        netscape4: true,
        modern_value: Some("M".to_string()),
        ancient_value: Some("A".to_string()),
        ..BrowserDraft::default()
    }
    .resolve(&Browser::default());
    assert_eq!(unlisted.class(Some(b"curl/8.0")), BrowserClass::Modern);
    assert_eq!(unlisted.modern_browser(Some(b"curl/8.0")), "M");
    assert_eq!(unlisted.class(Some(b"MyOld/1")), BrowserClass::Ancient);
    assert_eq!(unlisted.ancient_browser(Some(b"MyOld/1")), "A");
    assert_eq!(
        unlisted.class(Some(
            b"Mozilla/4.72 (X11; U; Linux 2.4.2 i386; en-US; rv:0.9.2)"
        )),
        BrowserClass::Ancient
    );
    assert_eq!(
        unlisted.class(Some(b"Mozilla/5.0 (X11; U; Linux; rv:1.9) Gecko/1")),
        BrowserClass::Modern
    );
    assert!(msie_browser(Some(
        b"Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"
    )));
    assert!(!msie_browser(Some(
        b"Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1) Opera 9.0"
    )));
    assert!(!msie_browser(Some(b"MSIE 6")));
    assert!(!msie_browser(Some(b"msie 8.0")));
    assert!(!msie_browser(None));
}

#[tokio::test]
async fn empty_gif_serves_exact_bytes_headers_head_and_conditionals() {
    let dir = tempfile::tempdir().unwrap();
    write_conf(
        dir.path(),
        "server { listen 127.0.0.1:0; location = /gif { empty_gif; empty_gif; } }",
    );
    let running = Running::boot(dir.path()).await;
    let raw = ask_bytes(running.addr, &get("/gif", &[])).await;
    assert!(status_has(&raw, "200"));
    let head = header_block(&raw);
    assert!(head.contains("content-type: image/gif\r\n"), "{head}");
    assert!(head.contains("content-length: 43\r\n"), "{head}");
    assert!(
        head.contains("last-modified: mon, 28 sep 1970 06:00:00 gmt\r\n"),
        "{head}"
    );
    assert!(!head.contains("etag:"), "{head}");
    assert!(!head.contains("accept-ranges:"), "{head}");
    let (_, body) = split_raw(&raw);
    assert_eq!(body, EMPTY_GIF.as_slice());
    assert_eq!(
        base64_standard(body),
        "R0lGODlhAQABAIABAAAAAP///yH5BAEAAAEALAAAAAABAAEAAAICTAEAOw=="
    );
    assert_eq!(
        body.iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>(),
        "47494638396101000100800100000000ffffff21f90401000001002c00000000010001000002024c01003b"
    );

    let raw = ask_bytes(running.addr, &call("HEAD", "/gif", "", "")).await;
    assert!(status_has(&raw, "200"));
    let head = header_block(&raw);
    assert!(head.contains("content-type: image/gif\r\n"), "{head}");
    assert!(head.contains("content-length: 43\r\n"), "{head}");
    assert!(split_raw(&raw).1.is_empty());

    let raw = ask_bytes(running.addr, &call("POST", "/gif", "", "")).await;
    assert!(status_has(&raw, "405"), "{}", header_block(&raw));
    assert_ne!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/gif", &["Range: bytes=0-3"])).await;
    assert!(status_has(&raw, "200"));
    assert_eq!(split_raw(&raw).1, EMPTY_GIF.as_slice());

    let raw = ask_bytes(
        running.addr,
        &get(
            "/gif",
            &["If-Modified-Since: Mon, 28 Sep 1970 06:00:00 GMT"],
        ),
    )
    .await;
    assert!(status_has(&raw, "304"), "{}", header_block(&raw));
    let head = header_block(&raw);
    assert!(
        head.contains("last-modified: mon, 28 sep 1970 06:00:00 gmt\r\n"),
        "{head}"
    );
    assert!(!head.contains("content-type:"), "{head}");
    assert!(!head.contains("content-length:"), "{head}");
    assert!(split_raw(&raw).1.is_empty());
    let raw = ask_bytes(
        running.addr,
        &get(
            "/gif",
            &["If-Modified-Since: Tue, 29 Sep 1970 06:00:00 GMT"],
        ),
    )
    .await;
    assert!(status_has(&raw, "200"));
    assert_eq!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/gif", &["If-None-Match: *"])).await;
    assert!(status_has(&raw, "304"));
    assert!(split_raw(&raw).1.is_empty());
    let raw = ask_bytes(running.addr, &get("/gif", &["If-None-Match: \"x\""])).await;
    assert!(status_has(&raw, "200"));
    assert_eq!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/gif", &["If-Match: \"x\""])).await;
    assert!(status_has(&raw, "412"));
    assert_ne!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/gif", &["If-Match: *"])).await;
    assert!(status_has(&raw, "200"));
    let raw = ask_bytes(
        running.addr,
        &get(
            "/gif",
            &["If-Unmodified-Since: Sun, 27 Sep 1970 06:00:00 GMT"],
        ),
    )
    .await;
    assert!(status_has(&raw, "412"));
    let raw = ask_bytes(
        running.addr,
        &get(
            "/gif",
            &["If-Unmodified-Since: Mon, 28 Sep 1970 06:00:00 GMT"],
        ),
    )
    .await;
    assert!(status_has(&raw, "200"));
    running.stop().await;
}

#[tokio::test]
async fn empty_gif_runs_after_access_and_internal_checks() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let root = slash(&root);
    let users = dir.path().join("users");
    std::fs::write(&users, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").unwrap();
    let users = slash(&users);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\";
                location = /denied {{ empty_gif; deny all; }}
                location = /only-get {{ empty_gif; limit_except GET {{ deny all; }} }}
                location = /auth {{ empty_gif; auth_basic \"gif\"; auth_basic_user_file \"{users}\"; }}
                location = /hidden {{ empty_gif; internal; }}
                location = /hop {{ rewrite ^/hop$ /hidden last; }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let raw = ask_bytes(running.addr, &get("/denied", &[])).await;
    assert!(status_has(&raw, "403"), "{}", header_block(&raw));
    assert_ne!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/only-get", &[])).await;
    assert!(status_has(&raw, "200"));
    assert_eq!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &call("POST", "/only-get", "", "")).await;
    assert!(status_has(&raw, "403"), "{}", header_block(&raw));
    assert_ne!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/auth", &[])).await;
    assert!(status_has(&raw, "401"), "{}", header_block(&raw));
    assert_ne!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(
        running.addr,
        &get("/auth", &["Authorization: Basic YWxpY2U6cGFzc3dvcmQ="]),
    )
    .await;
    assert!(status_has(&raw, "200"), "{}", header_block(&raw));
    assert_eq!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/hidden", &[])).await;
    assert!(status_has(&raw, "404"), "{}", header_block(&raw));
    assert_ne!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    let raw = ask_bytes(running.addr, &get("/hop", &[])).await;
    assert!(status_has(&raw, "200"), "{}", header_block(&raw));
    assert_eq!(split_raw(&raw).1, EMPTY_GIF.as_slice());
    running.stop().await;
}

#[tokio::test]
async fn browser_variables_follow_ua_boundaries_and_inheritance() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let root = slash(&root);
    write_conf(
        dir.path(),
        &format!(
            "server {{
                listen 127.0.0.1:0;
                root \"{root}\";
                modern_browser msie 7.0;
                modern_browser gecko 1.9;
                modern_browser safari 500;
                modern_browser konqueror 3.4;
                modern_browser_value modern;
                ancient_browser Netscape;
                ancient_browser_value old;
                location = /ua {{ return 200 \"m=$modern_browser a=$ancient_browser i=$msie\"; }}
                location = /unlisted {{
                    modern_browser unlisted;
                    modern_browser msie 8.0;
                    modern_browser_value M;
                    ancient_browser_value A;
                    return 200 \"m=$modern_browser a=$ancient_browser\";
                }}
                location = /old {{
                    modern_browser unlisted;
                    ancient_browser MyOld;
                    return 200 \"m=$modern_browser a=$ancient_browser\";
                }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let ua = |agent: &str| get("/ua", &[&format!("User-Agent: {agent}")]);
    let cases: [(&str, &str); 12] = [
        (
            "Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)",
            "m=modern a= i=1",
        ),
        (
            "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
            "m= a=old i=1",
        ),
        (
            "Mozilla/4.0 (compatible; MSIE 10.0; Windows NT 6.2)",
            "m=modern a= i=1",
        ),
        (
            "Mozilla/5.0 (Windows; U; Windows NT 5.1; ru-RU; rv:1.9) Gecko/20090605",
            "m=modern a= i=",
        ),
        (
            "Mozilla/5.0 (Windows; U; Windows NT 5.1; ru-RU; rv:1.8.1) Gecko/20061010",
            "m= a=old i=",
        ),
        (
            "Mozilla/5.0 (Macintosh; U; PPC Mac OS X; en) AppleWebKit/418.8 (KHTML, like Gecko) Safari/500",
            "m=modern a= i=",
        ),
        (
            "Mozilla/5.0 (Macintosh; U; PPC Mac OS X; en) AppleWebKit/418.8 (KHTML, like Gecko) Safari/499",
            "m= a=old i=",
        ),
        (
            "Mozilla/5.0 (compatible; Konqueror/3.5; FreeBSD) KHTML/3.5.1",
            "m=modern a= i=",
        ),
        (
            "Mozilla/5.0 (compatible; Konqueror/3.3; FreeBSD) KHTML/3.3.1",
            "m= a=old i=",
        ),
        (
            "Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 6.1) Opera 9.0",
            "m= a=old i=",
        ),
        ("curl/8.0", "m= a=old i="),
        ("Netscape 4.7", "m= a=old i="),
    ];
    for (agent, expected) in cases {
        let raw = ask(running.addr, &ua(agent)).await;
        assert!(raw.contains("HTTP/1.1 200"), "{agent}: {raw}");
        assert_eq!(body_of(&raw), expected, "{agent}");
    }
    let raw = ask(running.addr, &get("/ua", &[])).await;
    assert_eq!(body_of(&raw), "m= a=old i=");
    let raw = ask(running.addr, &get("/ua", &["User-Agent: MSIE 6"])).await;
    assert_eq!(body_of(&raw), "m= a=old i=");
    let raw = ask(running.addr, &get("/ua", &["User-Agent: msie 9.0"])).await;
    assert_eq!(body_of(&raw), "m= a=old i=");

    let raw = ask(running.addr, &get("/unlisted", &["User-Agent: curl/8.0"])).await;
    assert_eq!(body_of(&raw), "m=M a=");
    let raw = ask(
        running.addr,
        &get(
            "/unlisted",
            &["User-Agent: Mozilla/4.0 (compatible; MSIE 7.0; Windows NT 6.0)"],
        ),
    )
    .await;
    assert_eq!(body_of(&raw), "m= a=A");
    let raw = ask(
        running.addr,
        &get(
            "/unlisted",
            &["User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)"],
        ),
    )
    .await;
    assert_eq!(body_of(&raw), "m=M a=");
    let raw = ask(
        running.addr,
        &get("/unlisted", &["User-Agent: Netscape 4.7"]),
    )
    .await;
    assert_eq!(body_of(&raw), "m= a=A");

    let raw = ask(running.addr, &get("/old", &["User-Agent: Netscape 4.7"])).await;
    assert_eq!(body_of(&raw), "m=modern a=");
    let raw = ask(running.addr, &get("/old", &["User-Agent: MyOld/1"])).await;
    assert_eq!(body_of(&raw), "m= a=old");
    let raw = ask(
        running.addr,
        &get(
            "/old",
            &["User-Agent: Mozilla/4.0 (compatible; MSIE 9.0; Windows NT 6.1)"],
        ),
    )
    .await;
    assert_eq!(body_of(&raw), "m=modern a=");
    running.stop().await;
}

#[tokio::test]
async fn browser_and_referer_variables_work_at_server_level_and_in_add_header() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let root = slash(&root);
    write_conf(
        dir.path(),
        &format!(
            "server {{
                listen 127.0.0.1:0;
                root \"{root}\";
                server_name t;
                modern_browser msie 7.0;
                modern_browser_value yes;
                valid_referers example.com;
                if ($arg_server = 1) {{ return 200 \"server:$modern_browser:$invalid_referer\"; }}
                location / {{
                    add_header X-Modern $modern_browser always;
                    add_header X-Invalid $invalid_referer always;
                    return 200 \"loc:$modern_browser:$ancient_browser:$invalid_referer\";
                }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let modern = "User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)";
    let old = "User-Agent: curl/8.0";
    let raw = ask(
        running.addr,
        &get("/", &[modern, "Referer: http://example.com/x"]),
    )
    .await;
    let head = header_block(raw.as_bytes());
    assert_eq!(body_of(&raw), "loc:yes::");
    assert!(head.contains("x-modern: yes\r\n"), "{head}");
    assert!(
        head.lines().all(|line| {
            !line.starts_with("x-invalid:") || line["x-invalid:".len()..].trim().is_empty()
        }),
        "{head}"
    );
    let raw = ask(
        running.addr,
        &get("/", &[old, "Referer: http://evil.test/x"]),
    )
    .await;
    let head = header_block(raw.as_bytes());
    assert_eq!(body_of(&raw), "loc::1:1");
    assert!(
        head.lines().all(|line| {
            !line.starts_with("x-modern:") || line["x-modern:".len()..].trim().is_empty()
        }),
        "{head}"
    );
    assert!(head.contains("x-invalid: 1\r\n"), "{head}");
    let raw = ask(
        running.addr,
        &get("/?server=1", &[modern, "Referer: http://example.com/x"]),
    )
    .await;
    assert_eq!(body_of(&raw), "server:yes:");
    let raw = ask(
        running.addr,
        &get("/?server=1", &[old, "Referer: http://evil.test/x"]),
    )
    .await;
    assert_eq!(body_of(&raw), "server::1");
    running.stop().await;
}

#[tokio::test]
async fn referer_variables_cover_wildcards_paths_regex_ports_and_blocked() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    std::fs::write(root.join("note.txt"), "REFERER-FILE").unwrap();
    let root = slash(&root);
    write_conf(
        dir.path(),
        &format!(
            "server {{
                listen 127.0.0.1:0;
                root \"{root}\";
                server_name t;
                valid_referers none blocked server_names *.example.com example.* .dot.com \"~^re[.]test(/|$)\";
                location = /ref {{ return 200 \"i=$invalid_referer\"; }}
                location = /path {{
                    valid_referers example.com/ok;
                    return 200 \"i=$invalid_referer\";
                }}
                location = /override {{
                    valid_referers other.com;
                    return 200 \"i=$invalid_referer\";
                }}
                location = /star {{
                    valid_referers *.example.com;
                    return 200 \"i=$invalid_referer\";
                }}
                location = /names {{
                    valid_referers server_names;
                    return 200 \"i=$invalid_referer\";
                }}
                location = /if {{
                    valid_referers example.com;
                    if ($invalid_referer) {{ return 403; }}
                    return 200 \"ok\";
                }}
                location = /file {{ try_files /note.txt =404; }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let with_ref = |path: &str, referer: &str| get(path, &[&format!("Referer: {referer}")]);
    let cases: [(&str, &str); 13] = [
        ("http://evil.test/x", "i=1"),
        ("http://t/xx", "i="),
        ("HTTP://T:8080/x", "i="),
        ("http://a.example.com/x", "i="),
        ("http://example.co.uk/x", "i="),
        ("http://example.com/x", "i="),
        ("http://badexample.com/x", "i=1"),
        ("http://dot.com/x", "i="),
        ("http://a.dot.com/x", "i="),
        ("http://re.test/x", "i="),
        ("http://xre.test/x", "i=1"),
        ("http://user@t/x", "i=1"),
        ("http://t.evil/x", "i=1"),
    ];
    for (referer, expected) in cases {
        let raw = ask(running.addr, &with_ref("/ref", referer)).await;
        assert!(raw.contains("HTTP/1.1 200"), "{referer}: {raw}");
        assert_eq!(body_of(&raw), expected, "{referer}");
    }
    for referer in [
        "http://a.example.com:8080/x",
        "ftp://example.com/x",
        "not a url",
        "",
    ] {
        let raw = ask(running.addr, &with_ref("/ref", referer)).await;
        assert_eq!(body_of(&raw), "i=", "{referer}");
    }
    let raw = ask(running.addr, &get("/ref", &[])).await;
    assert_eq!(body_of(&raw), "i=");
    let raw = ask(running.addr, &with_ref("/ref", "http://example.com")).await;
    assert_eq!(body_of(&raw), "i=", "tail wildcard matches a bare host");

    for (referer, expected) in [
        ("http://example.com/ok", "i="),
        ("http://example.com/ok/x", "i="),
        ("http://example.com/okay", "i="),
        ("http://example.com:8080/ok/x", "i="),
        ("http://example.com/bad", "i=1"),
        ("http://example.com", "i=1"),
        ("http://example.com/OK", "i=1"),
    ] {
        let raw = ask(running.addr, &with_ref("/path", referer)).await;
        assert_eq!(body_of(&raw), expected, "{referer}");
    }
    let raw = ask(running.addr, &get("/path", &[])).await;
    assert_eq!(body_of(&raw), "i=1");

    let raw = ask(running.addr, &with_ref("/override", "http://other.com/x")).await;
    assert_eq!(body_of(&raw), "i=");
    let raw = ask(
        running.addr,
        &with_ref("/override", "http://a.example.com/x"),
    )
    .await;
    assert_eq!(body_of(&raw), "i=1");
    let raw = ask(running.addr, &get("/override", &[])).await;
    assert_eq!(body_of(&raw), "i=1");

    let raw = ask(running.addr, &with_ref("/star", "http://example.com/x")).await;
    assert_eq!(body_of(&raw), "i=1");
    let raw = ask(running.addr, &with_ref("/star", "http://a.example.com/x")).await;
    assert_eq!(body_of(&raw), "i=");

    let raw = ask(running.addr, &with_ref("/names", "http://t/xx")).await;
    assert_eq!(body_of(&raw), "i=");
    let raw = ask(running.addr, &with_ref("/names", "http://other.test/x")).await;
    assert_eq!(body_of(&raw), "i=1");
    let raw = ask(running.addr, &with_ref("/names", "http://t/x")).await;
    assert_eq!(body_of(&raw), "i=1");

    let raw = ask(running.addr, &with_ref("/if", "http://evil.test/x")).await;
    assert!(raw.contains("HTTP/1.1 403"), "{raw}");
    let raw = ask(running.addr, &with_ref("/if", "http://example.com/x")).await;
    assert!(raw.contains("HTTP/1.1 200"), "{raw}");
    assert_eq!(body_of(&raw), "ok");

    let raw = ask(running.addr, &with_ref("/file", "http://evil.test/x")).await;
    assert!(raw.contains("HTTP/1.1 403"), "{raw}");
    assert!(!body_of(&raw).contains("REFERER-FILE"));
    let raw = ask(running.addr, &with_ref("/file", "http://example.com/x")).await;
    assert!(raw.contains("HTTP/1.1 200"), "{raw}");
    assert!(body_of(&raw).contains("REFERER-FILE"));
    running.stop().await;
}

#[tokio::test]
async fn browser_and_referer_variables_are_in_access_log_snapshot() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("root");
    std::fs::create_dir(&root).unwrap();
    let root = slash(&root);
    let log = slash(&dir.path().join("access.log"));
    write_conf(
        dir.path(),
        &format!(
            "log_format vars \"$modern_browser|$ancient_browser|$msie|$invalid_referer\";
            server {{
                listen 127.0.0.1:0;
                root \"{root}\";
                server_name t;
                access_log \"{log}\" vars;
                modern_browser msie 7.0;
                modern_browser_value M;
                ancient_browser_value A;
                valid_referers example.com;
                location = /log {{ return 200 \"ok\"; }}
            }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let raw = ask(
        running.addr,
        &get(
            "/log",
            &[
                "User-Agent: Mozilla/4.0 (compatible; MSIE 8.0; Windows NT 6.1)",
                "Referer: http://evil.test/x",
            ],
        ),
    )
    .await;
    assert!(raw.contains("HTTP/1.1 200"), "{raw}");
    let raw = ask(
        running.addr,
        &get(
            "/log",
            &["User-Agent: curl/8.0", "Referer: http://example.com/x"],
        ),
    )
    .await;
    assert!(raw.contains("HTTP/1.1 200"), "{raw}");
    let path = std::path::PathBuf::from(log.replace('/', std::path::MAIN_SEPARATOR_STR));
    let mut text = String::new();
    for _ in 0..100 {
        text = std::fs::read_to_string(&path).unwrap_or_default();
        if text.lines().count() >= 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    running.stop().await;
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0], "M|-|1|1");
    assert_eq!(lines[1], "-|A|-|-");
}

#[test]
fn browser_and_referer_config_validation_and_inheritance() {
    let base = |body: &str| {
        format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; root /tmp; server_name t; {body} }} }}"
        )
    };
    for bad in [
        "location / { modern_browser; }",
        "location / { modern_browser firefox 3.0; }",
        "location / { modern_browser msie 7.x; }",
        "location / { modern_browser msie; }",
        "location / { modern_browser msie 7 extra; }",
        "location / { ancient_browser; }",
        "location / { modern_browser_value; }",
        "location / { modern_browser_value one two; }",
        "location / { ancient_browser_value; }",
        "location / { empty_gif x; }",
        "location / { valid_referers; }",
        "location / { valid_referers none; }",
        "location / { valid_referers blocked \"~foo\"; }",
        "location / { valid_referers \"~\"; }",
        "location / { valid_referers a.*.com; }",
        "location / { valid_referers example..com; }",
        "location / { valid_referers example.com example.com; }",
        "location / { valid_referers .example.com example.com; }",
        "location / { valid_referers *.example.com \"~\"; }",
    ] {
        let err = load_err(&base(bad));
        assert!(!err.is_empty(), "{bad}");
    }
    let bad = "server { listen 127.0.0.1:9; root /tmp; empty_gif; }";
    let err = load_err(&format!(
        "events {{ worker_connections 8; }} http {{ {bad} }}"
    ));
    assert!(err.contains("не в этом блоке"), "{bad}: {err}");
    let err = load_err(
        "events { worker_connections 8; } http { valid_referers example.com; server { listen 127.0.0.1:9; root /tmp; } }",
    );
    assert!(
        err.contains("valid_referers") && err.contains("не в этом блоке"),
        "{err}"
    );

    let load = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path).unwrap()
    };
    for good in [
        "location / { valid_referers \"~foo\"; }",
        "location / { valid_referers *.example.com example.com; }",
        "location / { valid_referers *.example.com example.*; }",
        "location / { valid_referers .example.com example.*; }",
        "location / { valid_referers server_names; }",
        "location / { valid_referers none server_names; }",
        "location / { valid_referers none example.com; valid_referers blocked other.com; }",
        "location / { modern_browser unlisted; }",
        "location / { modern_browser MSIE 7.0; ancient_browser netscape4 MyOld; }",
        "location / { modern_browser_value \"\"; ancient_browser_value off; }",
        "location / { empty_gif; empty_gif; }",
    ] {
        load(&base(good));
    }
    load("events { worker_connections 8; } http { modern_browser msie 7.0; modern_browser_value httpm; server { listen 127.0.0.1:9; root /tmp; location / { } } }");
    load("events { worker_connections 8; } http { server { listen 127.0.0.1:9; root /tmp; valid_referers example.com; location / { valid_referers other.com; } } }");

    let cfg = load(
        r#"
        events { worker_connections 8; }
        http {
            modern_browser msie 7.0;
            modern_browser_value httpm;
            ancient_browser Old;
            ancient_browser_value httpa;
            server {
                listen 127.0.0.1:9;
                root /tmp;
                modern_browser_value serverm;
                valid_referers example.com;
                location = /a { }
                location = /b { modern_browser gecko 1.9; }
                location = /c { modern_browser unlisted; }
                location = /d { ancient_browser New; }
                location = /own { valid_referers other.com; }
            }
        }
        "#,
    );
    let location = |path: &str| {
        cfg.sites[0]
            .locations
            .iter()
            .find(|location| {
                matches!(
                    &location.kind,
                    crate::config::LocationKind::Exact(found) if found == path
                )
            })
            .unwrap()
    };
    let a = location("/a");
    assert_eq!(a.extra.browser.modern_value, "serverm");
    assert_eq!(a.extra.browser.ancient_value, "httpa");
    assert_eq!(a.extra.browser.modern.len(), 2);
    assert!(a
        .extra
        .browser
        .modern
        .iter()
        .any(|entry| entry.browser == BrowserName::Msie && entry.version == 7_000_000));
    assert!(a
        .extra
        .browser
        .modern
        .iter()
        .any(|entry| entry.browser == BrowserName::Opera && entry.version == 4_001_000_000));
    assert_eq!(a.extra.browser.ancient, vec!["Old".to_string()]);
    let b = location("/b");
    assert_eq!(b.extra.browser.modern.len(), 2);
    assert!(b
        .extra
        .browser
        .modern
        .iter()
        .any(|entry| entry.browser == BrowserName::Gecko && entry.version == 1_090_000));
    assert!(!b
        .extra
        .browser
        .modern
        .iter()
        .any(|entry| entry.browser == BrowserName::Msie));
    assert_eq!(b.extra.browser.modern_value, "serverm");
    assert_eq!(b.extra.browser.ancient, vec!["Old".to_string()]);
    let c = location("/c");
    assert!(c.extra.browser.modern.is_empty());
    assert!(c.extra.browser.modern_unlisted);
    assert_eq!(c.extra.browser.ancient, vec!["Old".to_string()]);
    let d = location("/d");
    assert!(d
        .extra
        .browser
        .modern
        .iter()
        .any(|entry| entry.browser == BrowserName::Msie));
    assert_eq!(d.extra.browser.ancient, vec!["New".to_string()]);
    assert!(!d.extra.browser.netscape4);
    let own = location("/own");
    let rules = own.extra.referers.as_ref().unwrap();
    assert_eq!(rules.hosts.len(), 1);
    assert_eq!(rules.hosts[0].pattern, "other.com");
    let inherited = a.extra.referers.as_ref().unwrap();
    assert_eq!(inherited.hosts.len(), 1);
    assert_eq!(inherited.hosts[0].pattern, "example.com");
    assert!(!inherited.server_names);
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

fn chunked_payload(body: &str, sizes: &[usize]) -> String {
    let bytes = body.as_bytes();
    let mut out = String::new();
    let mut at = 0usize;
    let mut turn = 0usize;
    while at < bytes.len() {
        let want = sizes[turn % sizes.len()].max(1);
        let end = (at + want).min(bytes.len());
        let piece = std::str::from_utf8(&bytes[at..end]).unwrap();
        out.push_str(&format!("{:x}\r\n{piece}\r\n", piece.len()));
        at = end;
        turn += 1;
    }
    out.push_str("0\r\n\r\n");
    out
}

fn chunked_put(path: &str, payload: &str, extra_headers: &str) -> String {
    let extra = if extra_headers.is_empty() {
        String::new()
    } else {
        format!("{extra_headers}\r\n")
    };
    format!(
        "PUT {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n{extra}\r\n{payload}"
    )
}

fn files_under(dir: &Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    let Ok(entries) = std::fs::read_dir(dir) else {
        return out;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            out.extend(files_under(&path));
        } else {
            out.push(path);
        }
    }
    out
}

async fn wait_no_files(dir: &Path) {
    for _ in 0..100 {
        if files_under(dir).is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "остались временные файлы в {}: {:?}",
        dir.display(),
        files_under(dir)
    );
}

async fn wait_no_dav_parts(dir: &Path) {
    for _ in 0..100 {
        let leftovers: Vec<_> = files_under(dir)
            .into_iter()
            .filter(|path| {
                path.file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.starts_with(".nginr-"))
            })
            .collect();
        if leftovers.is_empty() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("остались .nginr-* временные файлы в {}", dir.display());
}

#[cfg(unix)]
fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o777
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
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
    let phase: Vec<&str> = body
        .lines()
        .find(|line| line.starts_with("Reading:"))
        .unwrap_or("")
        .split_whitespace()
        .collect();
    assert_eq!(phase.len(), 6, "{body}");
    let reading: u64 = phase[1].parse().unwrap();
    let writing: u64 = phase[3].parse().unwrap();
    let waiting: u64 = phase[5].parse().unwrap();
    assert_eq!(reading, 2, "{body}");
    assert_eq!(writing, 0, "{body}");
    assert_eq!(waiting, 0, "{body}");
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

#[tokio::test]
async fn userid_v1_sets_cookie_and_keeps_it_on_repeat() {
    let dir = tempfile::tempdir().unwrap();
    let root_dir = dir.path().join("root");
    std::fs::create_dir(&root_dir).unwrap();
    std::fs::write(root_dir.join("hello.txt"), "HELLO").unwrap();
    let root = slash(&root_dir);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ userid v1; userid_service 7; add_header X-Uid \"$uid_got|$uid_set\"; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let first = ask(running.addr, &get("/hello.txt", &[])).await;
    let cookie = first
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap_or_else(|| panic!("нет куки: {first}"));
    assert!(cookie.contains("uid="), "{cookie}");
    let value = cookie
        .split_once("uid=")
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .trim();
    let words = decode_userid_v1(value);
    assert_eq!(words[0], 7, "{value}");
    let uid_header = first
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("x-uid:"))
        .unwrap_or_else(|| panic!("нет X-Uid: {first}"));
    assert!(uid_header.contains(&format!("uid={value}")), "{uid_header}");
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
    let second_uid = second
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("x-uid:"))
        .unwrap_or_else(|| panic!("нет X-Uid: {second}"));
    assert!(
        second_uid.contains(&format!("uid={value}|")),
        "{second_uid}"
    );
    running.stop().await;
}

#[test]
fn not_yet_accepted_directive_fails_load() {
    // Parser for `mp4_limit_rate` is owned by the parent. Prefer a successful
    // load of `mp4; mp4_limit_rate 1k`. nginx_conf still rejects the directive
    // as unimplemented, so this test does not require that phrase.
    let text = "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { root /tmp; mp4; mp4_limit_rate 1k; } } }\n";
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    match crate::config::load(&path) {
        Ok(config) => {
            let extra = &config.sites[0].locations[0].extra;
            assert!(extra.mp4);
            assert_eq!(extra.mp4_limit_rate, 1024);
        }
        Err(err) => {
            let err = err.to_string();
            assert!(err.contains("mp4_limit_rate"), "{err}");
        }
    }
}

fn cookie_attr(cookie: &str, name: &str) -> bool {
    cookie
        .split(';')
        .any(|part| part.trim().eq_ignore_ascii_case(name))
}

fn userid_on() -> Userid {
    Userid {
        mode: UseridMode::On,
        ..Userid::default()
    }
}

#[test]
fn userid_cookie_keeps_legacy_flags_until_userid_flags_are_specified() {
    let userid = userid_on();
    assert!(!userid.flags.specified);
    let http = userid_cookie(&userid, false, None).expect("cookie");
    assert!(cookie_attr(&http, "HttpOnly"), "{http}");
    assert!(!cookie_attr(&http, "Secure"), "{http}");
    let https = userid_cookie(&userid, true, None).expect("cookie");
    assert!(cookie_attr(&https, "HttpOnly"), "{https}");
    assert!(cookie_attr(&https, "Secure"), "{https}");
}

#[test]
fn userid_cookie_honors_specified_httponly_and_secure_flags() {
    let mut userid = userid_on();
    userid.flags = UseridFlags {
        specified: true,
        httponly: true,
        secure: false,
    };
    let https = userid_cookie(&userid, true, None).expect("cookie");
    assert!(cookie_attr(&https, "HttpOnly"), "{https}");
    assert!(!cookie_attr(&https, "Secure"), "{https}");

    userid.flags = UseridFlags {
        specified: true,
        httponly: false,
        secure: true,
    };
    let http = userid_cookie(&userid, false, None).expect("cookie");
    assert!(!cookie_attr(&http, "HttpOnly"), "{http}");
    assert!(cookie_attr(&http, "Secure"), "{http}");

    userid.flags = UseridFlags {
        specified: true,
        httponly: true,
        secure: true,
    };
    let both = userid_cookie(&userid, false, None).expect("cookie");
    assert!(cookie_attr(&both, "HttpOnly"), "{both}");
    assert!(cookie_attr(&both, "Secure"), "{both}");
}

#[test]
fn userid_cookie_flags_off_omits_httponly_and_secure() {
    let mut userid = userid_on();
    // `userid_flags off` → specified, without HttpOnly or Secure.
    userid.flags = UseridFlags {
        specified: true,
        httponly: false,
        secure: false,
    };
    let http = userid_cookie(&userid, false, None).expect("cookie");
    assert!(!cookie_attr(&http, "HttpOnly"), "{http}");
    assert!(!cookie_attr(&http, "Secure"), "{http}");
    let https = userid_cookie(&userid, true, None).expect("cookie");
    assert!(!cookie_attr(&https, "HttpOnly"), "{https}");
    assert!(!cookie_attr(&https, "Secure"), "{https}");
}

fn cookie_value_of(cookie: &str) -> &str {
    cookie
        .split_once('=')
        .unwrap()
        .1
        .split(';')
        .next()
        .unwrap()
        .trim()
}

fn decode_userid_v1(value: &str) -> [u32; 4] {
    let bytes = crate::access::base64_decode(value).expect(value);
    assert_eq!(bytes.len(), 16, "{value}");
    let mut words = [0u32; 4];
    for (index, word) in words.iter_mut().enumerate() {
        let start = index * 4;
        *word = u32::from_ne_bytes(bytes[start..start + 4].try_into().unwrap());
    }
    words
}

#[test]
fn userid_v1_is_accepted_and_sets_nginx_cookie() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root /tmp; location / { userid v1; userid_service 42; } } }\n",
    )
    .unwrap();
    let config = crate::config::load(&path).expect("userid v1");
    assert_eq!(
        config.sites[0].locations[0].extra.userid.mode,
        UseridMode::V1
    );
    assert_eq!(config.sites[0].locations[0].extra.userid.service, Some(42));

    let userid = Userid {
        mode: UseridMode::V1,
        service: Some(42),
        ..Userid::default()
    };
    let cookie = userid_cookie(&userid, false, None).expect("cookie");
    let value = cookie_value_of(&cookie);
    assert!(value.ends_with("=="), "{value}");
    let words = decode_userid_v1(value);
    assert_eq!(words[0], 42);
    assert_ne!(words[3], 0);
    assert_eq!(words[3] & 0xff, 1);
    assert!(
        userid_cookie(&userid, false, Some(&format!("uid={value}"))).is_none(),
        "повтор с той же кукой не перевыпускает её"
    );
}

#[test]
fn userid_log_still_does_not_set_cookie() {
    let userid = Userid {
        mode: UseridMode::Log,
        ..Userid::default()
    };
    assert!(userid_cookie(&userid, false, None).is_none());
}

#[test]
fn stub_body_prints_live_reading_writing_waiting() {
    let live = Live::new();
    live.active.store(4, Ordering::SeqCst);
    live.accepts.store(10, Ordering::Relaxed);
    live.handled.store(9, Ordering::Relaxed);
    live.requests.store(8, Ordering::Relaxed);
    live.reading.store(1, Ordering::Relaxed);
    live.writing.store(2, Ordering::Relaxed);
    live.waiting.store(3, Ordering::Relaxed);
    assert_eq!(
        stub_body(&live),
        "Active connections: 4 \nserver accepts handled requests\n 10 9 8 \nReading: 1 Writing: 2 Waiting: 3 \n"
    );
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
    let unknown_link = load_err(&base("secure_link $unknown_secret; secure_link_md5 hello;"));
    assert!(unknown_link.contains("unknown_secret"), "{unknown_link}");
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
    // Константа без переменных — допустимое complex value, как в nginx.
    load_ok(&base(
        "secure_link XUFAKrxLKna5cZ2REBfFkg; secure_link_md5 hello;",
    ));
    load_ok(&base(
        "secure_link XUFAKrxLKna5cZ2REBfFkg,4102444800; secure_link_md5 hello;",
    ));
    load_ok(&base(
        "secure_link \"XUFAKrxLKna5cZ2REBfFkg\"; secure_link_md5 hello;",
    ));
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
fn dav_access_parses_nginx_permissions_and_is_inherited() {
    let parse = |args: &[&str]| {
        let owned: Vec<String> = args.iter().map(|arg| (*arg).to_string()).collect();
        DavAccess::parse(&owned)
    };
    assert_eq!(DavAccess::default().file_mode(), 0o600);
    assert_eq!(DavAccess::default().dir_mode(), 0o700);
    let cases: &[(&[&str], u32, u32)] = &[
        (&["user:r"], 0o400, 0o500),
        (&["user:rw"], 0o600, 0o700),
        (&["group:r"], 0o640, 0o750),
        (&["group:rw"], 0o660, 0o770),
        (&["all:r"], 0o604, 0o705),
        (&["all:rw"], 0o606, 0o707),
        (&["group:rw", "all:r"], 0o664, 0o775),
        (&["user:r", "group:rw", "all:r"], 0o464, 0o575),
        (&["group:rw", "all:r", "user:r"], 0o464, 0o575),
        (&["all:r", "group:r", "group:rw"], 0o664, 0o775),
        (&["user:r", "user:rw", "all:r"], 0o604, 0o705),
    ];
    for (args, file_mode, dir_mode) in cases {
        let parsed = parse(args).unwrap_or_else(|()| panic!("{args:?}"));
        assert_eq!(parsed.file_mode(), *file_mode, "{args:?}");
        assert_eq!(parsed.dir_mode(), *dir_mode, "{args:?}");
    }
    // nginx NGX_CONF_TAKE123: не более трёх классов; повтор класса и
    // перестановка аргументов допустимы (два последних случая выше).
    for args in [
        &[][..],
        &["user:rw", "group:rw", "all:r", "all:r"][..],
        &["user:rwx"][..],
        &["user:w"][..],
        &["user:x"][..],
        &["user:"][..],
        &["user"][..],
        &["owner:rw"][..],
        &["User:rw"][..],
        &["USER:rw"][..],
        &["user:RW"][..],
        &["group:r", "all:x"][..],
    ] {
        assert!(parse(args).is_err(), "{args:?}");
    }

    let load = |text: &str| {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path).unwrap()
    };
    let cfg = load(
        r#"
        events { worker_connections 8; }
        http {
            dav_access user:r group:rw all:r;
            server {
                listen 127.0.0.1:9;
                root /tmp;
                dav_access group:rw all:r;
                location = /inherit { }
                location = /own { dav_access user:r all:r; }
            }
            server {
                listen 127.0.0.1:9;
                root /tmp;
                location = /httpinherit { }
            }
        }
        "#,
    );
    let location = |path: &str| {
        cfg.sites
            .iter()
            .flat_map(|site| site.locations.iter())
            .find(|location| {
                matches!(
                    &location.kind,
                    crate::config::LocationKind::Exact(found) if found == path
                )
            })
            .unwrap()
    };
    assert_eq!(location("/inherit").extra.dav_access.file_mode(), 0o664);
    assert_eq!(location("/inherit").extra.dav_access.dir_mode(), 0o775);
    assert_eq!(location("/own").extra.dav_access.file_mode(), 0o404);
    assert_eq!(location("/own").extra.dav_access.dir_mode(), 0o505);
    assert_eq!(location("/httpinherit").extra.dav_access.file_mode(), 0o464);
    assert_eq!(location("/httpinherit").extra.dav_access.dir_mode(), 0o575);
    let defaults = load(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root /tmp; location = /d { } } }",
    );
    assert_eq!(
        defaults.sites[0].locations[0].extra.dav_access.file_mode(),
        0o600
    );
    assert_eq!(
        defaults.sites[0].locations[0].extra.dav_access.dir_mode(),
        0o700
    );

    for value in [
        "dav_access;",
        "dav_access user:rwx;",
        "dav_access user:r group:rw all:r all:r;",
        "dav_access user:rw group:r all;",
    ] {
        let err = load_err(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; root /tmp; location / {{ {value} }} }} }}"
        ));
        assert!(err.contains("dav_access"), "{value}: {err}");
    }
    for dup in [
        "http { dav_access user:r; dav_access group:r; server { listen 127.0.0.1:9; root /tmp; } }",
        "http { server { listen 127.0.0.1:9; root /tmp; dav_access user:r; dav_access group:r; } }",
        "http { server { listen 127.0.0.1:9; root /tmp; location / { dav_access user:r; dav_access group:r; } } }",
    ] {
        let err = load_err(&format!(
            "events {{ worker_connections 8; }} {dup}"
        ));
        assert!(
            err.contains("dav_access") && err.contains("повторяется"),
            "{dup}: {err}"
        );
    }
}

#[test]
fn mp4_rate_and_buffer_directives_are_still_unknown_or_unready() {
    let rate = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { mp4_limit_rate on; } } }\n",
    );
    assert!(rate.contains("не размер"), "{rate}");
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("nginx.conf"),
        "events { worker_connections 8; } http { mp4_buffer_size 512k; mp4_max_buffer_size 1m; server { listen 127.0.0.1:9; root /tmp; } }\n",
    )
    .unwrap();
    let config = crate::config::load(dir.path().join("nginx.conf")).unwrap();
    assert_eq!(config.sites[0].extra.mp4_buffer_size, 512 * 1024);
    assert_eq!(config.sites[0].extra.mp4_max_buffer_size, 1024 * 1024);
    let bad = load_err(
        "events { worker_connections 8; } http { mp4_buffer_size maybe; server { listen 127.0.0.1:9; root /tmp; } }\n",
    );
    assert!(bad.contains("не размер"), "{bad}");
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
async fn chunked_put_streams_small_and_spilled_large_bodies() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    let client_temp = dir.path().join("client-body");
    let root = slash(&jail);
    let temp = slash(&client_temp);
    write_conf(
        dir.path(),
        &format!(
            "client_body_buffer_size 256; client_body_temp_path \"{temp}\"; client_max_body_size 1m; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ dav_methods PUT; dav_access group:rw all:r; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;

    let small = chunked_payload("hello chunked", &[3, 7, 1]);
    let raw = ask(addr, &chunked_put("/small.txt", &small, "")).await;
    assert!(raw.contains("HTTP/1.1 201"), "{raw}");
    assert_eq!(
        std::fs::read(jail.join("small.txt")).unwrap(),
        b"hello chunked"
    );
    #[cfg(unix)]
    assert_eq!(mode_of(&jail.join("small.txt")), 0o664);

    // 300000 байт с разными размерами чанков: тело больше
    // client_body_buffer_size и должно переполниться во временный файл.
    let large: String = (0..300_000u32)
        .map(|index| char::from(b'a' + (index % 26) as u8))
        .collect();
    let payload = chunked_payload(&large, &[1, 2, 17, 4096, 8191]);
    let raw = ask(addr, &chunked_put("/large.txt", &payload, "")).await;
    assert!(raw.contains("HTTP/1.1 201"), "{raw}");
    let saved = std::fs::read(jail.join("large.txt")).unwrap();
    assert_eq!(saved.len(), large.len());
    assert_eq!(saved, large.as_bytes());
    #[cfg(unix)]
    assert_eq!(mode_of(&jail.join("large.txt")), 0o664);
    wait_no_files(&client_temp).await;
    wait_no_dav_parts(&jail).await;

    // Expect: 100-continue у chunked PUT: промежуточный 100 приходит только
    // после опроса тела, затем можно отправлять чанки.
    let mut socket = TcpStream::connect(addr).await.unwrap();
    let head = "PUT /expect.txt HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n";
    socket.write_all(head.as_bytes()).await.unwrap();
    let mut interim = Vec::new();
    let mut one = [0u8; 1];
    loop {
        let n = timeout(Duration::from_secs(8), socket.read(&mut one))
            .await
            .unwrap()
            .unwrap();
        assert_ne!(n, 0);
        interim.push(one[0]);
        if interim.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(interim.len() < 4096, "слишком длинный interim-ответ");
    }
    assert!(
        String::from_utf8_lossy(&interim).starts_with("HTTP/1.1 100"),
        "{:?}",
        String::from_utf8_lossy(&interim)
    );
    let continued = chunked_payload("continued", &[4, 5]);
    socket.write_all(continued.as_bytes()).await.unwrap();
    let raw = timeout(
        Duration::from_secs(8),
        crate::http::read_response(&mut socket),
    )
    .await
    .unwrap()
    .unwrap();
    let raw = String::from_utf8_lossy(&raw);
    assert!(raw.starts_with("HTTP/1.1 201"), "{raw}");
    assert_eq!(
        std::fs::read(jail.join("expect.txt")).unwrap(),
        b"continued"
    );
    wait_no_files(&client_temp).await;
    wait_no_dav_parts(&jail).await;
    running.stop().await;
}

#[tokio::test]
async fn chunked_put_abort_and_limit_keep_the_target_and_clean_temps() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    std::fs::write(jail.join("old.txt"), b"keep").unwrap();
    let client_temp = dir.path().join("client-body");
    let root = slash(&jail);
    let temp = slash(&client_temp);
    write_conf(
        dir.path(),
        &format!(
            "client_body_buffer_size 4; client_body_temp_path \"{temp}\"; client_max_body_size 64; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ dav_methods PUT MKCOL; create_full_put_path on; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;

    // Обрыв после полного первого чанка, но без завершающего 0-чанка.
    // 16 байт уже вытесняют тело из памяти в client_body_temp_path.
    let partial = "PUT /old.txt HTTP/1.1\r\nHost: t\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n10\r\n0123456789abcdef\r\n";
    let mut socket = TcpStream::connect(addr).await.unwrap();
    socket.write_all(partial.as_bytes()).await.unwrap();
    socket.shutdown().await.unwrap();
    let mut reply = [0u8; 1024];
    let read = timeout(Duration::from_secs(8), socket.read(&mut reply)).await;
    if let Ok(Ok(n)) = read {
        if n > 0 {
            let text = String::from_utf8_lossy(&reply[..n]);
            assert!(!text.contains("HTTP/1.1 201"), "{text}");
        }
    }
    drop(socket);
    wait_no_files(&client_temp).await;
    wait_no_dav_parts(&jail).await;
    assert_eq!(std::fs::read(jail.join("old.txt")).unwrap(), b"keep");

    let too_large = chunked_payload(&"x".repeat(65), &[7, 13, 2]);
    let raw = ask(addr, &chunked_put("/old.txt", &too_large, "")).await;
    assert!(raw.contains("HTTP/1.1 413"), "{raw}");
    assert_eq!(std::fs::read(jail.join("old.txt")).unwrap(), b"keep");
    let raw = ask(addr, &chunked_put("/new.txt", &too_large, "")).await;
    assert!(raw.contains("HTTP/1.1 413"), "{raw}");
    assert!(!jail.join("new.txt").exists());
    wait_no_files(&client_temp).await;
    wait_no_dav_parts(&jail).await;
    running.stop().await;
}

#[tokio::test]
async fn h2_put_data_without_content_length_is_accepted() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0 http2; root \"{root}\"; location / {{ dav_methods PUT; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let tcp = tokio::net::TcpStream::connect(running.addr).await.unwrap();
    let (mut client, connection) = h2::client::handshake(tcp).await.unwrap();
    tokio::spawn(connection);
    let request = hyper::Request::builder()
        .method(hyper::Method::PUT)
        .uri("/h2.txt")
        .body(())
        .unwrap();
    let (response, mut send) = client.send_request(request, false).unwrap();
    send.send_data(bytes::Bytes::from_static(b"h2 "), false)
        .unwrap();
    send.send_data(bytes::Bytes::from_static(b"data"), true)
        .unwrap();
    let response = timeout(Duration::from_secs(8), response)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        response.status(),
        hyper::StatusCode::CREATED,
        "{:?}",
        response.status()
    );
    assert_eq!(std::fs::read(jail.join("h2.txt")).unwrap(), b"h2 data");
    wait_no_dav_parts(&jail).await;
    running.stop().await;
}

#[cfg(unix)]
#[tokio::test]
async fn dav_access_sets_exact_unix_modes_for_dav_creation() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir(&jail).unwrap();
    for sub in ["default", "group", "read", "all"] {
        std::fs::create_dir(jail.join(sub)).unwrap();
        set_mode(&jail.join(sub), 0o755);
    }
    std::fs::write(jail.join("group").join("over.txt"), b"old").unwrap();
    set_mode(&jail.join("group").join("over.txt"), 0o600);
    std::fs::create_dir(jail.join("group").join("keepdir")).unwrap();
    set_mode(&jail.join("group").join("keepdir"), 0o750);
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; \
             location /default/ {{ dav_methods PUT MKCOL; }} \
             location /group/ {{ dav_methods PUT MKCOL; dav_access group:rw all:r; }} \
             location /read/ {{ dav_methods PUT MKCOL; dav_access user:r all:r; }} \
             location /all/ {{ dav_methods PUT MKCOL; dav_access all:rw; }} \
             location /full/ {{ dav_methods PUT; create_full_put_path on; dav_access group:rw all:r; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;
    for (prefix, file_mode, dir_mode) in [
        ("default", 0o600, 0o700),
        ("group", 0o664, 0o775),
        ("read", 0o404, 0o505),
        ("all", 0o606, 0o707),
    ] {
        let file = format!("/{prefix}/file.txt");
        let raw = ask(addr, &call("PUT", &file, "", "data")).await;
        assert!(raw.contains("HTTP/1.1 201"), "{prefix}: {raw}");
        let saved = jail.join(prefix).join("file.txt");
        assert_eq!(mode_of(&saved), file_mode, "file {prefix}");
        let dir_path = format!("/{prefix}/made");
        let raw = ask(addr, &call("MKCOL", &dir_path, "", "")).await;
        assert!(raw.contains("HTTP/1.1 201"), "{prefix}: {raw}");
        assert_eq!(
            mode_of(&jail.join(prefix).join("made")),
            dir_mode,
            "dir {prefix}"
        );
    }
    // PUT заменяет назначение временным файлом (nginx chmod + rename):
    // существующий файл получает режим dav_access, а существующий каталог
    // не меняется.
    let raw = ask(addr, &call("PUT", "/group/over.txt", "", "new")).await;
    assert!(raw.contains("HTTP/1.1 204"), "{raw}");
    assert_eq!(mode_of(&jail.join("group").join("over.txt")), 0o664);
    assert_eq!(
        std::fs::read(jail.join("group").join("over.txt")).unwrap(),
        b"new"
    );
    let raw = ask(addr, &call("PUT", "/group/keepdir/in.txt", "", "in")).await;
    assert!(raw.contains("HTTP/1.1 201"), "{raw}");
    assert_eq!(mode_of(&jail.join("group").join("keepdir")), 0o750);
    assert_eq!(
        mode_of(&jail.join("group").join("keepdir").join("in.txt")),
        0o664
    );
    // create_full_put_path создаёт недостающие каталоги с dir_access.
    let raw = ask(addr, &call("PUT", "/full/sub/a.txt", "", "Z")).await;
    assert!(raw.contains("HTTP/1.1 201"), "{raw}");
    assert_eq!(mode_of(&jail.join("full")), 0o775);
    assert_eq!(mode_of(&jail.join("full").join("sub")), 0o775);
    assert_eq!(mode_of(&jail.join("full").join("sub").join("a.txt")), 0o664);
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
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location /seek/ {{ mp4; }} location /key/ {{ mp4; mp4_start_key_frame on; }} location /late/ {{ mp4; mp4_max_buffer_size 1m; }} }}"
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
        ImageEncode::default(),
    )
    .unwrap_err();
    assert!(matches!(err, ImageFail::TooBig), "{err:?}");
    let png = noisy_png(32, 32);
    let resized = filter_image(
        &png,
        ImageFilter::Resize {
            width: 8,
            height: 8,
        },
        ImageEncode::default(),
    )
    .unwrap();
    let ImageOut::Bytes { content_type, body } = resized else {
        panic!("не png");
    };
    assert_eq!(content_type, "image/png");
    assert!(body.starts_with(b"\x89PNG\r\n\x1a\n"));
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
    // `image_filter_sharpen` и interlace/transparency/webp теперь принимаются;
    // их разбор проверяется отдельным тестом.
    for name in [
        "image_filter_sharpen 10",
        "image_filter_sharpen 0",
        "image_filter_interlace off",
        "image_filter_interlace on",
        "image_filter_transparency off",
        "image_filter_transparency on",
        "image_filter_webp_quality 80",
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("nginx.conf"),
            format!(
                "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; root /tmp; location / {{ {name}; }} }} }}\n"
            ),
        )
        .unwrap();
        crate::config::load(dir.path().join("nginx.conf"))
            .unwrap_or_else(|err| panic!("{name}: {err}"));
    }
    let entities = load_err(
        "events { worker_connections 8; } http { xml_external_entities on; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(
        entities.contains("xml_external_entities on не принимается"),
        "{entities}"
    );
    let xml_entities = load_err(
        "events { worker_connections 8; } http { xml_entities ../a.dtd; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(xml_entities.contains("xml_entities"), "{xml_entities}");
    let modified = load_err(
        "events { worker_connections 8; } http { xslt_last_modified maybe; server { listen 127.0.0.1:9; } }\n",
    );
    assert!(modified.contains("xslt_last_modified"), "{modified}");
    assert!(modified.contains("on или off"), "{modified}");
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

#[test]
fn image_filter_sharpen_parses_inherits_overrides_and_rejects_bad_values() {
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
    let options = |sharpen: u32| ImageOptions { sharpen };

    let config = parse(concat!(
        "events { worker_connections 8; } http {",
        "image_filter_sharpen 50;",
        "server { listen 127.0.0.1:9; server_name first; root /tmp;",
        " location /inherited/ { image_filter resize 16 16; }",
        " location /zero/ { image_filter rotate 90; image_filter_sharpen 0; }",
        " location /order/ { image_filter_sharpen 30; image_filter resize 8 8; }",
        " location /off-mode/ { image_filter_sharpen 25; }",
        " location /explicit-off/ { image_filter resize 8 8;",
        "   image_filter_interlace off; image_filter_transparency off; }",
        "}",
        "server { listen 127.0.0.1:9; server_name second; root /tmp; image_filter_sharpen 20;",
        " location /server-inherited/ { image_filter crop 8 8; }",
        " location /server-off/ { image_filter crop 8 8; image_filter_sharpen 0; }",
        " location /big/ { image_filter resize 8 8; image_filter_sharpen 1001; }",
        "}",
        "}",
    ));
    let inherited = extra_at(&config, "/inherited/");
    assert_eq!(inherited.image_sharpen, 50);
    assert_eq!(
        inherited.image,
        ImageFilter::Processed(
            ImageProcess::Resize {
                width: 16,
                height: 16,
            },
            options(50),
        )
    );
    let zero = extra_at(&config, "/zero/");
    assert_eq!(zero.image_sharpen, 0);
    assert_eq!(zero.image, ImageFilter::Rotate(90));
    let order = extra_at(&config, "/order/");
    assert_eq!(order.image_sharpen, 30);
    assert_eq!(
        order.image,
        ImageFilter::Processed(
            ImageProcess::Resize {
                width: 8,
                height: 8,
            },
            options(30),
        )
    );
    let off_mode = extra_at(&config, "/off-mode/");
    assert_eq!(off_mode.image_sharpen, 25);
    assert_eq!(off_mode.image, ImageFilter::Off);
    let explicit_off = extra_at(&config, "/explicit-off/");
    assert_eq!(explicit_off.image_sharpen, 50);
    assert_eq!(
        explicit_off.image,
        ImageFilter::Processed(
            ImageProcess::Resize {
                width: 8,
                height: 8,
            },
            options(50),
        )
    );
    let server_inherited = extra_at(&config, "/server-inherited/");
    assert_eq!(server_inherited.image_sharpen, 20);
    assert_eq!(
        server_inherited.image,
        ImageFilter::Processed(
            ImageProcess::Crop {
                width: 8,
                height: 8,
            },
            options(20),
        )
    );
    let server_off = extra_at(&config, "/server-off/");
    assert_eq!(server_off.image_sharpen, 0);
    assert_eq!(
        server_off.image,
        ImageFilter::Crop {
            width: 8,
            height: 8,
        }
    );
    // nginx не ограничивает sharpen сверху (документация: процент может
    // превышать 100), поэтому 1001 — валидное значение.
    let big = extra_at(&config, "/big/");
    assert_eq!(big.image_sharpen, 1001);

    let inner = |directive: &str| {
        format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {directive}; }} }} }}\n"
        )
    };
    for (directive, name) in [
        (
            "image_filter_sharpen 10; image_filter_sharpen 20",
            "image_filter_sharpen",
        ),
        (
            "image_filter_sharpen 0; image_filter_sharpen 0",
            "image_filter_sharpen",
        ),
        (
            "image_filter_interlace off; image_filter_interlace off",
            "image_filter_interlace",
        ),
        (
            "image_filter_transparency off; image_filter_transparency off",
            "image_filter_transparency",
        ),
        (
            "image_filter_jpeg_quality 80; image_filter_jpeg_quality 81",
            "image_filter_jpeg_quality",
        ),
        (
            "image_filter_webp_quality 80; image_filter_webp_quality 81",
            "image_filter_webp_quality",
        ),
    ] {
        let err = load_err(&inner(directive));
        assert!(err.contains(name), "{directive}: {err}");
        assert!(err.contains("повторяется"), "{directive}: {err}");
    }
    for directive in [
        "image_filter_sharpen -1",
        "image_filter_sharpen abc",
        "image_filter_sharpen 1.5",
        "image_filter_sharpen +5",
        "image_filter_sharpen 4294967296",
        "image_filter_sharpen",
        "image_filter_sharpen 10 20",
        "image_filter_interlace maybe",
        "image_filter_transparency maybe",
        "image_filter_transparency 1",
    ] {
        let err = load_err(&inner(directive));
        let name = directive.split_whitespace().next().unwrap();
        assert!(err.contains(name), "{directive}: {err}");
    }
    for directive in [
        "image_filter_webp_quality 0",
        "image_filter_webp_quality 101",
        "image_filter_webp_quality garbage",
        "image_filter_interlace maybe",
        "image_filter_transparency maybe",
    ] {
        let err = load_err(&inner(directive));
        let name = directive.split_whitespace().next().unwrap();
        assert!(err.contains(name), "{directive}: {err}");
    }
    // Эти директивы, как и в nginx, допустимы в http/server/location.
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("nginx.conf"),
        "events { worker_connections 8; } http { image_filter_sharpen 10; image_filter_interlace off; image_filter_transparency off; image_filter_jpeg_quality 85; image_filter_webp_quality 70; server { listen 127.0.0.1:9; root /tmp; image_filter_sharpen 20; image_filter_interlace on; image_filter_transparency on; image_filter_jpeg_quality 80; image_filter_webp_quality 60; location / { image_filter resize 8 8; image_filter_sharpen 30; image_filter_interlace off; image_filter_transparency off; image_filter_jpeg_quality 70; image_filter_webp_quality 50; } } }\n",
    )
    .unwrap();
    let config = crate::config::load(dir.path().join("nginx.conf")).unwrap();
    let extra = extra_at(&config, "/");
    assert!(!extra.image_interlace);
    assert!(!extra.image_transparency);
    assert_eq!(extra.jpeg_quality, 70);
    assert_eq!(extra.webp_quality, 50);
}

#[test]
fn xslt_last_modified_parses_defaults_inheritance_overrides_and_rejects_bad_values() {
    let parse = |text: &str| -> crate::config::Config {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(path).unwrap()
    };
    fn named<'a>(config: &'a crate::config::Config, name: &str) -> &'a crate::config::Site {
        config
            .sites
            .iter()
            .find(|site| site.names.iter().any(|item| item == name))
            .unwrap_or_else(|| panic!("нет server {name}"))
    }
    let location = |site: &crate::config::Site, path: &str| -> Extra {
        site.locations
            .iter()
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

    // Без директивы nginx подставляет 0 (off) на каждом уровне.
    let defaults = parse(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; server_name plain; root /tmp; location / { } } }\n",
    );
    assert!(!named(&defaults, "plain").extra.xslt_last_modified);
    assert!(!location(named(&defaults, "plain"), "/").xslt_last_modified);

    let config = parse(concat!(
        "events { worker_connections 8; } http {",
        "xslt_last_modified on;",
        "server { listen 127.0.0.1:9; server_name inherited; root /tmp;",
        " location /inherit/ { }",
        " location /override/ { xslt_last_modified off; }",
        "}",
        "server { listen 127.0.0.1:9; server_name overridden; root /tmp; xslt_last_modified off;",
        " location /inherit-off/ { }",
        " location /override-on/ { xslt_last_modified on; }",
        "}",
        "server { listen 127.0.0.1:9; server_name server-on; root /tmp; xslt_last_modified on;",
        " location /server-on-inherit/ { }",
        "}",
        "}",
    ));
    let inherited = named(&config, "inherited");
    assert!(inherited.extra.xslt_last_modified);
    assert!(location(inherited, "/inherit/").xslt_last_modified);
    assert!(!location(inherited, "/override/").xslt_last_modified);

    let overridden = named(&config, "overridden");
    assert!(!overridden.extra.xslt_last_modified);
    assert!(!location(overridden, "/inherit-off/").xslt_last_modified);
    assert!(location(overridden, "/override-on/").xslt_last_modified);

    let server_on = named(&config, "server-on");
    assert!(server_on.extra.xslt_last_modified);
    assert!(location(server_on, "/server-on-inherit/").xslt_last_modified);

    for text in [
        "events { worker_connections 8; } http { xslt_last_modified on; xslt_last_modified off; server { listen 127.0.0.1:9; } }\n",
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; xslt_last_modified on; xslt_last_modified off; } }\n",
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xslt_last_modified on; xslt_last_modified off; } } }\n",
    ] {
        let err = load_err(text);
        assert!(err.contains("xslt_last_modified"), "{err}");
        assert!(err.contains("повторяется"), "{err}");
    }
    for directive in [
        "xslt_last_modified maybe",
        "xslt_last_modified 1",
        "xslt_last_modified ON",
    ] {
        let err = load_err(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {directive}; }} }} }}\n"
        ));
        assert!(err.contains("xslt_last_modified"), "{directive}: {err}");
        assert!(err.contains("on или off"), "{directive}: {err}");
    }
    for directive in ["xslt_last_modified", "xslt_last_modified on off"] {
        let err = load_err(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {directive}; }} }} }}\n"
        ));
        assert!(err.contains("нужен один аргумент"), "{directive}: {err}");
    }
}

#[test]
fn xslt_stylesheet_appends_in_order_and_replaces_inherited_list() {
    let dir = tempfile::tempdir().unwrap();
    for name in ["a.xsl", "b.xsl", "loc.xsl"] {
        std::fs::write(dir.path().join(name), b"<xsl/>").unwrap();
    }
    let canon = |name: &str| std::fs::canonicalize(dir.path().join(name)).unwrap();
    let path = dir.path().join("nginx.conf");
    std::fs::write(
        &path,
        "events { worker_connections 8; } http { xslt_stylesheet a.xsl; server { listen 127.0.0.1:9; server_name sheets; root /tmp; location /keep/ { } location /two/ { xslt_stylesheet a.xsl; xslt_stylesheet b.xsl; } location /own/ { xslt_stylesheet loc.xsl; } } }\n",
    )
    .unwrap();
    let config = crate::config::load(&path).unwrap();
    let site = config
        .sites
        .iter()
        .find(|site| site.names.iter().any(|item| item == "sheets"))
        .unwrap();
    let location = |prefix: &str| -> Extra {
        site.locations
            .iter()
            .find(|location| {
                matches!(
                    &location.kind,
                    crate::config::LocationKind::Prefix { path, .. } if path == prefix
                )
            })
            .unwrap()
            .extra
            .clone()
    };
    let two = location("/two/");
    assert_eq!(two.xslt, vec![canon("a.xsl"), canon("b.xsl")]);
    let keep = location("/keep/");
    assert_eq!(keep.xslt, vec![canon("a.xsl")]);
    let own = location("/own/");
    assert_eq!(own.xslt.len(), 1);
    assert_eq!(own.xslt, vec![canon("loc.xsl")]);

    let err = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xslt_stylesheet a.xsl b.xsl; } } }\n",
    );
    assert!(err.contains("нужен один аргумент"), "{err}");
}

#[test]
fn xml_entities_parses_inherits_overrides_and_rejects_unsafe_files() {
    let dir = tempfile::tempdir().unwrap();
    let entities =
        "<!ENTITY greeting \"hello\">\n<!-- comment -->\n<!ENTITY nested \"&greeting;!\">\n";
    let other = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!ENTITY other \"world\">\n";
    for (name, text) in [
        ("entities.dtd", entities),
        ("other.dtd", other),
        (
            "bad_external.dtd",
            "<!ENTITY secret SYSTEM \"file:///etc/passwd\">\n",
        ),
        ("bad_parameter.dtd", "<!ENTITY % pe \"x\">\n"),
        ("bad_element.dtd", "<!ELEMENT note ANY>\n"),
        ("empty.dtd", "<!-- only a comment -->\n"),
    ] {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    std::fs::create_dir(dir.path().join("subdir")).unwrap();
    let outside_dir = tempfile::tempdir().unwrap();
    let outside_file = outside_dir.path().join("outside.dtd");
    std::fs::write(&outside_file, other).unwrap();
    let outside = slash(&outside_file);

    let parse = |text: &str| -> crate::config::Config {
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(path).unwrap()
    };
    let load_err_here = |text: &str| -> String {
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(path).unwrap_err().to_string()
    };
    fn named<'a>(config: &'a crate::config::Config, name: &str) -> &'a crate::config::Site {
        config
            .sites
            .iter()
            .find(|site| site.names.iter().any(|item| item == name))
            .unwrap_or_else(|| panic!("нет server {name}"))
    }
    let location = |site: &crate::config::Site, path: &str| -> Extra {
        site.locations
            .iter()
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
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; server_name plain; root /tmp; location / { } } }\n",
    );
    assert!(named(&defaults, "plain").extra.xml_entities.is_none());
    assert!(location(named(&defaults, "plain"), "/")
        .xml_entities
        .is_none());

    let config = parse(concat!(
        "events { worker_connections 8; } http {",
        "xml_entities entities.dtd;",
        "server { listen 127.0.0.1:9; server_name inherited; root /tmp;",
        " location /inherit/ { }",
        " location /override/ { xml_entities other.dtd; }",
        "}",
        "server { listen 127.0.0.1:9; server_name overridden; root /tmp; xml_entities other.dtd;",
        " location /inherit-other/ { }",
        " location /override-first/ { xml_entities entities.dtd; }",
        "}",
        "}",
    ));
    let inherited = named(&config, "inherited");
    assert_eq!(
        inherited.extra.xml_entities.as_deref(),
        Some(entities),
        "http → server"
    );
    assert_eq!(
        location(inherited, "/inherit/").xml_entities.as_deref(),
        Some(entities),
        "server → location"
    );
    assert_eq!(
        location(inherited, "/override/").xml_entities.as_deref(),
        Some(other)
    );
    let overridden = named(&config, "overridden");
    assert_eq!(overridden.extra.xml_entities.as_deref(), Some(other));
    assert_eq!(
        location(overridden, "/inherit-other/")
            .xml_entities
            .as_deref(),
        Some(other)
    );
    assert_eq!(
        location(overridden, "/override-first/")
            .xml_entities
            .as_deref(),
        Some(entities)
    );

    let absolute_inside = slash(&dir.path().join("entities.dtd"));
    let absolute = parse(&format!(
        "events {{ worker_connections 8; }} http {{ xml_entities \"{absolute_inside}\"; server {{ listen 127.0.0.1:9; server_name absolute; root /tmp; }} }}\n"
    ));
    assert_eq!(
        named(&absolute, "absolute").extra.xml_entities.as_deref(),
        Some(entities)
    );

    for text in [
        "events { worker_connections 8; } http { xml_entities entities.dtd; xml_entities other.dtd; server { listen 127.0.0.1:9; } }\n",
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; xml_entities entities.dtd; xml_entities other.dtd; } }\n",
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { xml_entities entities.dtd; xml_entities other.dtd; } } }\n",
    ] {
        let err = load_err_here(text);
        assert!(err.contains("xml_entities"), "{err}");
        assert!(err.contains("повторяется"), "{err}");
    }

    for directive in [
        "xml_entities missing.dtd",
        "xml_entities ../outside.dtd",
        "xml_entities http://example.invalid/entities.dtd",
        "xml_entities $dtd",
        "xml_entities subdir",
    ] {
        let err = load_err_here(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {directive}; }} }} }}\n"
        ));
        assert!(err.contains("xml_entities"), "{directive}: {err}");
    }
    let err = load_err_here(&format!(
        "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ xml_entities \"{outside}\"; }} }} }}\n"
    ));
    assert!(err.contains("xml_entities"), "absolute outside: {err}");

    for name in [
        "bad_external.dtd",
        "bad_parameter.dtd",
        "bad_element.dtd",
        "empty.dtd",
    ] {
        let err = load_err_here(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ xml_entities {name}; }} }} }}\n"
        ));
        assert!(err.contains("xml_entities"), "{name}: {err}");
    }
    for directive in ["xml_entities", "xml_entities entities.dtd other.dtd"] {
        let err = load_err_here(&format!(
            "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {directive}; }} }} }}\n"
        ));
        assert!(err.contains("нужен один аргумент"), "{directive}: {err}");
    }
    let wrong_context = load_err_here(
        "events { worker_connections 8; xml_entities entities.dtd; } http { server { listen 127.0.0.1:9; } }\n",
    );
    assert!(wrong_context.contains("xml_entities"), "{wrong_context}");
}

#[tokio::test]
async fn image_filter_sharpen_reaches_http_output() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    for name in ["plain", "zero", "sharp", "huge"] {
        std::fs::create_dir_all(jail.join(name)).unwrap();
    }
    let png = noisy_png(48, 48);
    for name in ["plain", "zero", "sharp", "huge"] {
        std::fs::write(jail.join(name).join("dot.png"), &png).unwrap();
    }
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; \
             location /plain/ {{ image_filter resize 24 24; }} \
             location /zero/ {{ image_filter resize 24 24; image_filter_sharpen 0; image_filter_interlace off; image_filter_transparency off; }} \
             location /sharp/ {{ image_filter resize 24 24; image_filter_sharpen 150; }} \
             location /huge/ {{ image_filter resize 24 24; image_filter_sharpen 1001; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let plain = ask_bytes(running.addr, &get("/plain/dot.png", &[])).await;
    let zero = ask_bytes(running.addr, &get("/zero/dot.png", &[])).await;
    let sharp = ask_bytes(running.addr, &get("/sharp/dot.png", &[])).await;
    let huge = ask_bytes(running.addr, &get("/huge/dot.png", &[])).await;
    running.stop().await;
    for (name, raw) in [
        ("plain", &plain),
        ("zero", &zero),
        ("sharp", &sharp),
        ("huge", &huge),
    ] {
        assert!(
            status_has(raw, "200"),
            "{name}: {:?}",
            &raw[..raw.len().min(80)]
        );
        let (head, body) = split_raw(raw);
        let head = String::from_utf8_lossy(head);
        assert!(
            head.to_ascii_lowercase().contains("image/png"),
            "{name}: {head}"
        );
        assert!(body.starts_with(b"\x89PNG\r\n\x1a\n"), "{name}");
        assert!(image::load_from_memory(body).is_ok(), "{name}: не PNG");
    }
    assert_eq!(
        split_raw(&plain).1,
        split_raw(&zero).1,
        "sharpen 0 = без sharpen"
    );
    assert_ne!(
        split_raw(&plain).1,
        split_raw(&sharp).1,
        "image_filter_sharpen 150 обязан изменить тело ответа"
    );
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
    assert!(head.to_ascii_lowercase().contains("image/png"), "{head}");
    assert!(
        body.starts_with(b"\x89PNG\r\n\x1a\n"),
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
async fn xslt_stylesheets_chain_in_source_order() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir_all(jail.join("chain")).unwrap();
    std::fs::create_dir_all(jail.join("one")).unwrap();
    std::fs::write(jail.join("chain").join("page.xml"), b"<note>hi</note>").unwrap();
    std::fs::write(jail.join("one").join("page.xml"), b"<note>hi</note>").unwrap();
    let sheet_one = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><one><xsl:value-of select="note"/></one></xsl:template></xsl:stylesheet>"#;
    let sheet_two = r#"<xsl:stylesheet version="1.0" xmlns:xsl="http://www.w3.org/1999/XSL/Transform"><xsl:template match="/"><two><xsl:value-of select="one"/></two></xsl:template></xsl:stylesheet>"#;
    std::fs::write(dir.path().join("one.xsl"), sheet_one).unwrap();
    std::fs::write(dir.path().join("two.xsl"), sheet_two).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; location /chain/ {{ xslt_stylesheet one.xsl; xslt_stylesheet two.xsl; }} location /one/ {{ xslt_stylesheet one.xsl; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let chained = ask(running.addr, &get("/chain/page.xml", &[])).await;
    assert!(chained.contains("200"), "{chained}");
    let chained_body = body_of(&chained);
    assert!(chained_body.contains("<two>"), "{chained}");
    assert!(chained_body.contains("hi"), "{chained}");
    let single = ask(running.addr, &get("/one/page.xml", &[])).await;
    assert!(single.contains("200"), "{single}");
    let single_body = body_of(&single);
    assert!(single_body.contains("<one>"), "{single}");
    assert!(single_body.contains("hi"), "{single}");
    assert!(!single_body.contains("<two>"), "{single}");
    running.stop().await;
}

#[tokio::test]
async fn xslt_last_modified_controls_validators_and_conditionals() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    std::fs::create_dir_all(&jail).unwrap();
    let source: &[u8] = b"<?xml version=\"1.0\"?><note>hello</note>";
    let modified: i64 = 1_577_934_245;
    for name in ["default", "off", "on", "on-no-etag", "off-no-etag"] {
        let folder = jail.join(name);
        std::fs::create_dir_all(&folder).unwrap();
        let file = folder.join("page.xml");
        std::fs::write(&file, source).unwrap();
        std::fs::OpenOptions::new()
            .write(true)
            .open(&file)
            .unwrap()
            .set_modified(UNIX_EPOCH + Duration::from_secs(modified as u64))
            .unwrap();
    }
    std::fs::write(dir.path().join("sheet.xsl"), NOTE_SHEET).unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; \
             location /default/ {{ xslt_stylesheet sheet.xsl; }} \
             location /off/ {{ xslt_stylesheet sheet.xsl; xslt_last_modified off; }} \
             location /on/ {{ xslt_stylesheet sheet.xsl; xslt_last_modified on; }} \
             location /on-no-etag/ {{ etag off; xslt_stylesheet sheet.xsl; xslt_last_modified on; }} \
             location /off-no-etag/ {{ etag off; xslt_stylesheet sheet.xsl; xslt_last_modified off; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;

    let original = format!("\"{modified:x}-{:x}\"", source.len());
    let weak = format!("W/{original}");
    let lm_h = "last-modified: thu, 02 jan 2020 03:04:05 gmt\r\n";
    let strong_h = format!("etag: {}\r\n", original.to_ascii_lowercase());
    let weak_h = format!("etag: {}\r\n", weak.to_ascii_lowercase());
    let transformed = |raw: &[u8]| {
        assert!(status_has(raw, "200"), "{:?}", header_block(raw));
        let (_, body) = split_raw(raw);
        assert!(
            String::from_utf8_lossy(body).contains("hello"),
            "тело не преобразовано: {:?}",
            body
        );
    };
    let clean = |head: &str| {
        assert!(!head.contains("last-modified:"), "{head}");
        assert!(!head.contains("etag:"), "{head}");
    };

    // Значение по умолчанию (и явный off): XSLT очищает оба валидатора.
    for name in ["default", "off"] {
        let raw = ask_bytes(addr, &get(&format!("/{name}/page.xml"), &[])).await;
        transformed(&raw);
        clean(&header_block(&raw));
    }
    // on сохраняет Last-Modified и ослабляет ETag.
    let raw = ask_bytes(addr, &get("/on/page.xml", &[])).await;
    transformed(&raw);
    let head = header_block(&raw);
    assert!(head.contains(lm_h), "{head}");
    assert!(head.contains(&weak_h), "{head}");
    assert!(!head.contains(&strong_h), "{head}");

    // Условные запросы nginx проверяет по исходному файлу до XSLT. Поэтому
    // совпавший IMS/INM даёт 304 с исходными сильными валидаторами даже при
    // xslt_last_modified off (body filter для 304 не выполняется).
    let ims_same = "If-Modified-Since: Thu, 02 Jan 2020 03:04:05 GMT";
    for name in ["default", "off", "on"] {
        let raw = ask_bytes(addr, &get(&format!("/{name}/page.xml"), &[ims_same])).await;
        assert!(status_has(&raw, "304"), "{name}: {}", header_block(&raw));
        let head = header_block(&raw);
        assert!(head.contains(lm_h), "{name}: {head}");
        assert!(head.contains(&strong_h), "{name}: {head}");
        assert!(!head.contains("content-type:"), "{name}: {head}");
        assert!(!head.contains("content-length:"), "{name}: {head}");
        assert!(split_raw(&raw).1.is_empty(), "{name}");
    }
    let ims_old = "If-Modified-Since: Wed, 01 Jan 2020 03:04:05 GMT";
    for name in ["default", "off"] {
        let raw = ask_bytes(addr, &get(&format!("/{name}/page.xml"), &[ims_old])).await;
        transformed(&raw);
        clean(&header_block(&raw));
    }
    let raw = ask_bytes(addr, &get("/on/page.xml", &[ims_old])).await;
    transformed(&raw);
    let head = header_block(&raw);
    assert!(head.contains(lm_h), "{head}");
    assert!(head.contains(&weak_h), "{head}");

    let inm_strong = format!("If-None-Match: {original}");
    let inm_weak = format!("If-None-Match: {weak}");
    for header in [inm_strong.as_str(), inm_weak.as_str()] {
        for name in ["default", "off", "on"] {
            let raw = ask_bytes(addr, &get(&format!("/{name}/page.xml"), &[header])).await;
            assert!(status_has(&raw, "304"), "{name}: {}", header_block(&raw));
            let head = header_block(&raw);
            assert!(head.contains(&strong_h), "{name}: {head}");
            assert!(split_raw(&raw).1.is_empty(), "{name}");
        }
    }
    let inm_other = "If-None-Match: \"other\"";
    for name in ["default", "off"] {
        let raw = ask_bytes(addr, &get(&format!("/{name}/page.xml"), &[inm_other])).await;
        transformed(&raw);
        clean(&header_block(&raw));
    }
    let raw = ask_bytes(addr, &get("/on/page.xml", &[inm_other])).await;
    transformed(&raw);
    assert!(header_block(&raw).contains(&weak_h));

    // etag off: on оставляет Last-Modified без ETag; `*` всё равно матчится.
    let raw = ask_bytes(addr, &get("/on-no-etag/page.xml", &[])).await;
    transformed(&raw);
    let head = header_block(&raw);
    assert!(head.contains(lm_h), "{head}");
    assert!(!head.contains("etag:"), "{head}");
    let raw = ask_bytes(addr, &get("/off-no-etag/page.xml", &[])).await;
    transformed(&raw);
    clean(&header_block(&raw));
    for name in ["on-no-etag", "off-no-etag"] {
        let raw = ask_bytes(
            addr,
            &get(&format!("/{name}/page.xml"), &["If-None-Match: *"]),
        )
        .await;
        assert!(status_has(&raw, "304"), "{name}: {}", header_block(&raw));
        let head = header_block(&raw);
        assert!(head.contains(lm_h), "{name}: {head}");
        assert!(!head.contains("etag:"), "{name}: {head}");
        assert!(split_raw(&raw).1.is_empty(), "{name}");
    }

    // If-Match использует сильное сравнение, If-Unmodified-Since — mtime.
    let if_match = format!("If-Match: {original}");
    for name in ["off", "on"] {
        let raw = ask_bytes(
            addr,
            &get(&format!("/{name}/page.xml"), &[if_match.as_str()]),
        )
        .await;
        transformed(&raw);
    }
    let if_match_weak = format!("If-Match: {weak}");
    let raw = ask_bytes(addr, &get("/on/page.xml", &[if_match_weak.as_str()])).await;
    assert!(status_has(&raw, "412"), "{}", header_block(&raw));
    let raw = ask_bytes(addr, &get("/off/page.xml", &["If-Match: \"other\""])).await;
    assert!(status_has(&raw, "412"), "{}", header_block(&raw));
    let raw = ask_bytes(addr, &get("/on-no-etag/page.xml", &["If-Match: *"])).await;
    transformed(&raw);
    let ius_old = "If-Unmodified-Since: Wed, 01 Jan 2020 03:04:05 GMT";
    for name in ["off", "on"] {
        let raw = ask_bytes(addr, &get(&format!("/{name}/page.xml"), &[ius_old])).await;
        assert!(status_has(&raw, "412"), "{name}: {}", header_block(&raw));
    }
    let ius_same = "If-Unmodified-Since: Thu, 02 Jan 2020 03:04:05 GMT";
    let raw = ask_bytes(addr, &get("/on/page.xml", &[ius_same])).await;
    transformed(&raw);
    assert!(header_block(&raw).contains(&weak_h));

    // HEAD не доходит до xslt body filter: заголовки и валидаторы исходные.
    for name in ["default", "off", "on"] {
        let raw = ask_bytes(addr, &call("HEAD", &format!("/{name}/page.xml"), "", "")).await;
        assert!(status_has(&raw, "200"), "{name}: {}", header_block(&raw));
        assert!(split_raw(&raw).1.is_empty(), "{name}");
        let head = header_block(&raw);
        assert!(head.contains(lm_h), "{name}: {head}");
        assert!(head.contains(&strong_h), "{name}: {head}");
        assert!(!head.contains(&weak_h), "{name}: {head}");
        assert!(
            head.contains(&format!("content-length: {}\r\n", source.len())),
            "{name}: {head}"
        );
    }

    running.stop().await;
}

#[tokio::test]
async fn xml_entities_substitutes_entities_and_blocks_external_reads() {
    let dir = tempfile::tempdir().unwrap();
    let jail = dir.path().join("jail");
    for name in [
        "external",
        "internal",
        "override",
        "on",
        "xxe",
        "no-doctype",
        "precedence",
    ] {
        std::fs::create_dir_all(jail.join(name)).unwrap();
    }
    let entities = "<!ENTITY greeting \"hello from entities\">\n<!ENTITY nested \"&greeting;!\">\n<!ENTITY markup \"<em>entity</em>\">\n";
    let other = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!ENTITY other \"other value\">\n";
    std::fs::write(dir.path().join("entities.dtd"), entities).unwrap();
    std::fs::write(dir.path().join("other.dtd"), other).unwrap();
    std::fs::write(dir.path().join("sheet.xsl"), NOTE_SHEET).unwrap();
    let outside = tempfile::tempdir().unwrap();
    let secret = outside.path().join("secret.txt");
    std::fs::write(&secret, "SECRET-ENTITY-MARKER").unwrap();
    let secret_id = slash(&secret);

    std::fs::write(
        jail.join("external").join("page.xml"),
        "<!DOCTYPE note SYSTEM \"http://127.0.0.1:1/ignored.dtd\"><note>&greeting; | &nested; | &markup;</note>",
    )
    .unwrap();
    std::fs::write(
        jail.join("internal").join("page.xml"),
        "<!DOCTYPE note [<!ENTITY local \"local\">]><note>&local; | &greeting;</note>",
    )
    .unwrap();
    std::fs::write(
        jail.join("override").join("page.xml"),
        "<!DOCTYPE note SYSTEM \"ignored.dtd\"><note>&other;</note>",
    )
    .unwrap();
    std::fs::write(
        jail.join("on").join("page.xml"),
        "<!DOCTYPE note SYSTEM \"ignored.dtd\"><note>&greeting;</note>",
    )
    .unwrap();
    std::fs::write(
        jail.join("xxe").join("page.xml"),
        format!("<!DOCTYPE note [<!ENTITY secret SYSTEM \"{secret_id}\">]><note>&secret;</note>"),
    )
    .unwrap();
    std::fs::write(
        jail.join("no-doctype").join("page.xml"),
        "<note>&greeting;</note>",
    )
    .unwrap();
    std::fs::write(
        jail.join("precedence").join("page.xml"),
        "<!DOCTYPE note [<!ENTITY greeting \"local wins\">]><note>&greeting;</note>",
    )
    .unwrap();
    let root = slash(&jail);
    write_conf(
        dir.path(),
        &format!(
            "server {{ listen 127.0.0.1:0; root \"{root}\"; xml_entities entities.dtd; \
             location /external/ {{ xslt_stylesheet sheet.xsl; }} \
             location /internal/ {{ xslt_stylesheet sheet.xsl; }} \
             location /override/ {{ xslt_stylesheet sheet.xsl; xml_entities other.dtd; }} \
             location /on/ {{ xslt_stylesheet sheet.xsl; xslt_last_modified on; }} \
             location /xxe/ {{ xslt_stylesheet sheet.xsl; }} \
             location /no-doctype/ {{ xslt_stylesheet sheet.xsl; }} \
             location /precedence/ {{ xslt_stylesheet sheet.xsl; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let addr = running.addr;

    let external = ask(addr, &get("/external/page.xml", &[])).await;
    assert!(external.contains("200"), "{external}");
    assert!(
        body_of(&external).contains("hello from entities | hello from entities! | entity"),
        "{external}"
    );
    let internal = ask(addr, &get("/internal/page.xml", &[])).await;
    assert!(internal.contains("200"), "{internal}");
    assert!(
        body_of(&internal).contains("local | hello from entities"),
        "{internal}"
    );
    let overridden = ask(addr, &get("/override/page.xml", &[])).await;
    assert!(overridden.contains("200"), "{overridden}");
    assert!(body_of(&overridden).contains("other value"), "{overridden}");
    let precedence = ask(addr, &get("/precedence/page.xml", &[])).await;
    assert!(precedence.contains("200"), "{precedence}");
    assert!(body_of(&precedence).contains("local wins"), "{precedence}");

    let on = ask(addr, &get("/on/page.xml", &[])).await;
    assert!(on.contains("200"), "{on}");
    assert!(body_of(&on).contains("hello from entities"), "{on}");
    let head = header_block(on.as_bytes());
    assert!(head.contains("last-modified:"), "{head}");
    assert!(head.contains("etag: w/"), "{head}");

    let xxe = ask(addr, &get("/xxe/page.xml", &[])).await;
    assert!(xxe.contains("500"), "{xxe}");
    assert!(!xxe.contains("SECRET-ENTITY-MARKER"), "{xxe}");
    let no_doctype = ask(addr, &get("/no-doctype/page.xml", &[])).await;
    assert!(no_doctype.contains("500"), "{no_doctype}");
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

#[tokio::test]
async fn geoip_country_code3_and_uid_variables_expand() {
    let known = std::net::Ipv4Addr::new(10, 1, 2, 3);
    let dir = tempfile::tempdir().unwrap();
    let country = dir.path().join("country.mmdb");
    std::fs::write(&country, country_mmdb(known, "FI")).unwrap();
    std::fs::write(dir.path().join("hello.txt"), "HELLO").unwrap();
    let root = slash(dir.path());
    let country_path = slash(&country);
    write_conf(
        dir.path(),
        &format!(
            "geoip_country \"{country_path}\"; server {{ listen 127.0.0.1:0; root \"{root}\"; set_real_ip_from 127.0.0.1; real_ip_header X-Real-IP; location /geo {{ return 200 $geoip_country_code3; }} location / {{ userid on; userid_p3p 'CP=\"NOI ADM DEV PSAi COM NAV OUR OTRo STP IND DEM\"'; add_header X-Uid \"$uid_got|$uid_set\"; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let geo = ask(running.addr, &get("/geo", &["X-Real-IP: 10.1.2.3"])).await;
    assert_eq!(body_of(&geo), "FIN", "{geo}");
    let first = ask(running.addr, &get("/hello.txt", &[])).await;
    assert!(first.to_ascii_lowercase().contains("p3p:"), "{first}");
    let uid_header = first
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("x-uid:"))
        .unwrap_or_else(|| panic!("нет X-Uid: {first}"));
    assert!(uid_header.contains('|'), "{uid_header}");
    assert!(uid_header.contains("uid="), "{uid_header}");
    let cookie = first
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("set-cookie:"))
        .unwrap_or_else(|| panic!("нет куки: {first}"));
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
    let second_uid = second
        .lines()
        .find(|line| line.to_ascii_lowercase().starts_with("x-uid:"))
        .unwrap_or_else(|| panic!("нет X-Uid: {second}"));
    assert!(second_uid.contains(&format!("{value}|")), "{second_uid}");
    running.stop().await;
}

#[tokio::test]
async fn geoip_org_reads_mmdb_paths_and_proxy_uses_forwarded_for() {
    let known = std::net::Ipv4Addr::new(10, 1, 2, 3);
    let other = std::net::Ipv4Addr::new(10, 9, 9, 9);
    let hop = std::net::Ipv4Addr::new(10, 8, 8, 8);
    let dir = tempfile::tempdir().unwrap();
    let org = dir.path().join("org.mmdb");
    let country = dir.path().join("country.mmdb");
    std::fs::write(
        &org,
        org_mmdb(&[
            (known, "autonomous_system_organization", "Example ASN"),
            (other, "organization", "Example Org"),
        ]),
    )
    .unwrap();
    std::fs::write(
        &country,
        country_rows(&[(known, "FI"), (other, "US"), (hop, "SE")]),
    )
    .unwrap();
    let root = slash(dir.path());
    let org_path = slash(&org);
    let country_path = slash(&country);
    write_conf(
        dir.path(),
        &format!(
            "geoip_org \"{org_path}\"; geoip_country \"{country_path}\"; geoip_proxy 127.0.0.1; geoip_proxy 10.8.8.8; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 $geoip_org; }} location /cc {{ return 200 $geoip_country_code; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let asn = ask(running.addr, &get("/", &["X-Forwarded-For: 10.1.2.3"])).await;
    assert_eq!(body_of(&asn), "Example ASN", "{asn}");
    let fallback = ask(running.addr, &get("/", &["X-Forwarded-For: 10.9.9.9"])).await;
    assert_eq!(body_of(&fallback), "Example Org", "{fallback}");
    let last = ask(
        running.addr,
        &get("/cc", &["X-Forwarded-For: 10.1.2.3, 10.9.9.9"]),
    )
    .await;
    assert_eq!(body_of(&last), "US", "{last}");
    let ignored = ask(running.addr, &get("/", &[])).await;
    assert_eq!(body_of(&ignored), "", "{ignored}");
    running.stop().await;

    write_conf(
        dir.path(),
        &format!(
            "geoip_country \"{country_path}\"; geoip_proxy 127.0.0.1; geoip_proxy 10.8.8.8; geoip_proxy_recursive on; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 $geoip_country_code; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let walked = ask(
        running.addr,
        &get("/", &["X-Forwarded-For: 10.1.2.3, 10.8.8.8"]),
    )
    .await;
    assert_eq!(body_of(&walked), "FI", "{walked}");
    let leftmost = ask(
        running.addr,
        &get("/", &["X-Forwarded-For: 10.8.8.8, 127.0.0.1"]),
    )
    .await;
    assert_eq!(body_of(&leftmost), "SE", "{leftmost}");
    running.stop().await;

    write_conf(
        dir.path(),
        &format!(
            "geoip_country \"{country_path}\"; server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 $geoip_country_code; }} }}"
        ),
    );
    let running = Running::boot(dir.path()).await;
    let no_proxy = ask(running.addr, &get("/", &["X-Forwarded-For: 10.1.2.3"])).await;
    assert_eq!(body_of(&no_proxy), "", "{no_proxy}");
    running.stop().await;
}

#[test]
fn geoip_org_and_proxy_config_validation() {
    let dir = tempfile::tempdir().unwrap();
    let root = slash(dir.path());
    let org = dir.path().join("org.mmdb");
    std::fs::write(
        &org,
        org_mmdb(&[(
            std::net::Ipv4Addr::new(10, 1, 2, 3),
            "autonomous_system_organization",
            "Example ASN",
        )]),
    )
    .unwrap();
    let org_path = slash(&org);
    write_conf(
        dir.path(),
        &format!(
            "geoip_org \"{org_path}\"; geoip_proxy 192.168.0.0/16; geoip_proxy_recursive off; server {{ listen 127.0.0.1:9; root \"{root}\"; }}"
        ),
    );
    crate::config::load(dir.path().join("nginx.conf")).unwrap();
    let duplicate = load_err(&format!(
        "events {{ worker_connections 8; }} http {{ geoip_org \"{org_path}\"; geoip_org \"{org_path}\"; server {{ listen 127.0.0.1:9; root \"{root}\"; }} }}\n"
    ));
    assert!(duplicate.contains("geoip_org"), "{duplicate}");
    assert!(duplicate.contains("повторяется"), "{duplicate}");
    let bad_proxy = load_err(
        "events { worker_connections 8; } http { geoip_proxy not-an-address; server { listen 127.0.0.1:9; root /tmp; } }\n",
    );
    assert!(bad_proxy.contains("geoip_proxy"), "{bad_proxy}");
    let bad_flag = load_err(
        "events { worker_connections 8; } http { geoip_proxy_recursive maybe; server { listen 127.0.0.1:9; root /tmp; } }\n",
    );
    assert!(bad_flag.contains("geoip_proxy_recursive"), "{bad_flag}");
    let location = load_err(
        "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { root /tmp; geoip_org country.dat; } } }\n",
    );
    assert!(location.contains("geoip_org"), "{location}");
    assert!(location.contains("не в этом блоке"), "{location}");
}

#[test]
fn geoip_url_and_bad_file_do_not_start() {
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
    std::fs::write(
        dir.path().join("nginx.conf"),
        "events { worker_connections 8; } stream { geoip_country a.mmdb; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; } }\n",
    )
    .unwrap();
    let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
    let text = err.to_string();
    assert!(
        text.contains("нет файла") || text.contains("нужен файл mmdb"),
        "{text}"
    );
}

struct MmdbNode {
    left: u32,
    right: u32,
}

fn country_mmdb(ip: std::net::Ipv4Addr, code: &str) -> Vec<u8> {
    country_rows(&[(ip, code)])
}

fn country_rows(rows: &[(std::net::Ipv4Addr, &str)]) -> Vec<u8> {
    let built: Vec<_> = rows
        .iter()
        .map(|(ip, code)| {
            let mut record = Vec::new();
            mmdb_size(&mut record, 7, 1);
            mmdb_string(&mut record, "country");
            mmdb_size(&mut record, 7, 1);
            mmdb_string(&mut record, "iso_code");
            mmdb_string(&mut record, code);
            (*ip, record)
        })
        .collect();
    mmdb_file(&built, "GeoIP2-Country")
}

fn org_mmdb(rows: &[(std::net::Ipv4Addr, &str, &str)]) -> Vec<u8> {
    let built: Vec<_> = rows
        .iter()
        .map(|(ip, field, value)| {
            let mut record = Vec::new();
            mmdb_size(&mut record, 7, 1);
            mmdb_string(&mut record, field);
            mmdb_string(&mut record, value);
            (*ip, record)
        })
        .collect();
    mmdb_file(&built, "GeoLite2-ASN")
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
    let plain = filter_image_blocking(b"plain".to_vec(), ImageFilter::Test, ImageEncode::default())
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
            ImageEncode::default(),
        )
        .await
    })
    .await
    .unwrap()
    .unwrap();
    let ImageOut::Bytes { body, .. } = outcome else {
        panic!("ожидался PNG");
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
        let first = filter_image_blocking(bad, ImageFilter::Size, ImageEncode::default())
            .await
            .unwrap();
        let second = filter_image_blocking(
            huge,
            ImageFilter::Resize {
                width: 8,
                height: 8,
            },
            ImageEncode::default(),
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
