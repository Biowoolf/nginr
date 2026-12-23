//! Модульные тесты `vars::tests`: шаблоны, builtins, rewrite/if, secure_link,
//! fastcgi и лог-фаза. Сценарии перенесены из `src/vars.rs` без изменений.

use std::collections::HashSet;
use std::time::Duration;

use hyper::HeaderMap;

use crate::config::{FileBase, LocationKind};
use crate::extra::SecureLink;

use super::eval::crc32;
use super::script::cond_holds;
use super::*;

fn known() -> HashSet<String> {
    HashSet::new()
}

#[test]
fn expansion_is_data_and_brace_form_works() {
    let template = parse_template("x${http_x_inject}y", false, &known()).unwrap();
    let headers = HeaderMap::new();
    let http = HttpVars::default();
    let mut req = Req::from_parts(
        Parts {
            uri: "/".into(),
            args: String::new(),
            request_uri: "/".into(),
            host: "h".into(),
            remote_addr: "127.0.0.1".into(),
            scheme: "http".into(),
            method: "GET".into(),
            server_name: "h".into(),
            content_length: String::new(),
            ..Parts::default()
        },
        headers,
        &http,
    );
    req.assigned
        .insert("http_x_inject".into(), "server { root /elsewhere".into());
    let text = req.expand(&template).unwrap();
    assert_eq!(text, "xserver { root /elsewherey");
}

#[test]
fn unknown_name_is_rejected() {
    let err = parse_template("$msec", false, &known()).unwrap_err();
    assert!(err.contains("ещё не принимается"), "{err}");
}

#[test]
fn encoded_dots_and_dotdot_stay_inside() {
    assert!(accept_rewritten("/../secret", "", false).is_err());
    assert!(accept_rewritten("/%2e%2e/secret", "", false).is_err());
    assert!(accept_rewritten("/%2E%2E%2Fsecret", "", false).is_err());
    assert!(accept_rewritten("/foo/%2e%2e/secret", "", false).is_err());
    let (path, _) = accept_rewritten("/etc/passwd", "", false).unwrap();
    assert_eq!(path, "/etc/passwd");
    assert!(!path.starts_with("/../"));
}

#[test]
fn same_split_key_stays_in_one_bucket() {
    let key = b"alpha";
    let first = crc32(key) % 10_000;
    let second = crc32(key) % 10_000;
    assert_eq!(first, second);
    assert!(parse_share("50%").unwrap() == 5000);
    assert!(parse_share("0.5%").unwrap() == 50);
    assert!(parse_share("100%").unwrap() == 10_000);
    assert!(parse_share("101%").is_err());
}

fn phase_req<'a>(http: &'a HttpVars, https: bool) -> Req<'a> {
    let mut headers = HeaderMap::new();
    headers.insert("host", "Example.Test".parse().unwrap());
    headers.insert("content-type", "text/plain; charset=utf-8".parse().unwrap());
    headers.insert(
        "cookie",
        "Session=first; a=one; Theme=dark".parse().unwrap(),
    );
    headers.append("cookie", "session=second; b=two".parse().unwrap());
    headers.insert("authorization", "Basic YWxpY2U6c2VjcmV0".parse().unwrap());
    headers.insert("x-multi", "one".parse().unwrap());
    headers.append("x-multi", "two".parse().unwrap());
    headers.insert("x-canary", "a\"b\\c\tline".parse().unwrap());
    Req::from_parts(
        Parts {
            uri: "/path".into(),
            args: "a=1&b=2".into(),
            request_uri: "/path?a=1&b=2".into(),
            host: "example.test".into(),
            remote_addr: "203.0.113.5".into(),
            scheme: if https { "https" } else { "http" }.into(),
            method: "GET".into(),
            server_name: "example.test".into(),
            content_length: "0".into(),
            protocol: "HTTP/1.1".into(),
            remote_port: "51234".into(),
            server_addr: "198.51.100.7".into(),
            server_port: "8443".into(),
            https,
            request_id: "00000000000000ff".into(),
            request_length: 321,
        },
        headers,
        http,
    )
}

#[test]
fn request_phase_builtins_have_real_values() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, true);
    assert_eq!(req.get("remote_port"), "51234");
    assert_eq!(req.get("server_addr"), "198.51.100.7");
    assert_eq!(req.get("server_port"), "8443");
    assert_eq!(req.get("content_type"), "text/plain; charset=utf-8");
    assert_eq!(req.get("https"), "on");
    assert_eq!(req.get("is_args"), "?");
    assert_eq!(req.get("request_id"), "00000000000000ff");
    assert_eq!(req.get("request"), "GET /path?a=1&b=2 HTTP/1.1");
    assert_eq!(req.get("request_length"), "321");
    assert_eq!(req.get("remote_user"), "alice");
    assert_eq!(req.get("cookie_session"), "first");
    assert_eq!(req.get("cookie_a"), "one");
    assert_eq!(req.get("cookie_theme"), "dark");
    assert_eq!(req.get("cookie_missing"), "");
    assert_eq!(req.get("http_x_multi"), "one, two");
    // Ответных величин до лог-фазы ещё нет.
    assert_eq!(req.get("status"), "");
    assert_eq!(req.get("request_time"), "");
    assert_eq!(req.get("body_bytes_sent"), "");
    assert_eq!(req.get("bytes_sent"), "");
    assert_eq!(req.get("sent_http_content_type"), "");
    // Время локальное в формате Common Log Format.
    let time = req.get("time_local");
    assert_eq!(time.len(), 26, "{time}");
    assert_eq!(&time[2..3], "/");
    assert_eq!(time.as_bytes()[20], b' ');
    assert!(matches!(time.as_bytes()[21], b'+' | b'-'), "{time}");
    // Без args `$is_args` пуст, `$https` для http пуст.
    req.args.clear();
    assert_eq!(req.get("is_args"), "");
    let mut plain = phase_req(&http, false);
    assert_eq!(plain.get("https"), "");
}

#[test]
fn response_phase_builtins_are_filled_from_access_values() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, true);
    let mut sent = HeaderMap::new();
    sent.insert("content-type", "application/json".parse().unwrap());
    sent.insert("x-test", "one".parse().unwrap());
    sent.append("x-test", "two".parse().unwrap());
    sent.insert("set-cookie", "sid=secret-cookie".parse().unwrap());
    req.set_access(AccessValues {
        status: 201,
        request_time: Duration::from_micros(1_234_000),
        body_bytes_sent: 17,
        bytes_sent: 231,
        sent_headers: sent,
    });
    assert_eq!(req.get("status"), "201");
    assert_eq!(req.get("request_time"), "1.234");
    assert_eq!(req.get("body_bytes_sent"), "17");
    assert_eq!(req.get("bytes_sent"), "231");
    assert_eq!(req.get("sent_http_content_type"), "application/json");
    assert_eq!(req.get("sent_http_x_test"), "one, two");
    assert_eq!(req.get("sent_http_set_cookie"), "sid=secret-cookie");
    assert_eq!(req.get("sent_http_missing"), "");
}

#[test]
fn validation_accepts_snapshot_names_and_dynamic_prefixes() {
    let template = parse_template(
        "$remote_port $server_addr $server_port $content_type $https $is_args $request_id \
         $cookie_sid $sent_http_content_type $status $request_time $request_length \
         $body_bytes_sent $bytes_sent $request $time_local $remote_user \
         $hostname $pid",
        false,
        &known(),
    )
    .unwrap();
    assert!(template.mentions("status"));
    assert!(parse_template("$cookie_", false, &known()).is_ok());
    assert!(parse_template("$sent_http_", false, &known()).is_ok());
    // Неизвестные и нереализованные (upstream_*) по-прежнему ошибка.
    for raw in ["$upstream_addr", "$upstream_status"] {
        let err = parse_template(raw, false, &known()).unwrap_err();
        assert!(err.contains("ещё не принимается"), "{raw}: {err}");
    }
}

#[test]
fn log_rendering_escapes_values_and_uses_dash_for_empty() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, true);
    let template = parse_template(
        "\"$http_x_canary\" \"$http_referer\" \"$cookie_a\" \"$status\"",
        false,
        &known(),
    )
    .unwrap();
    let line = req.expand_log(&template, LogEscape::Default).unwrap();
    // Кавычки/обратный слеш экранируются, перевод строки — \x0A, пустое
    // значение — дефис, литералы формата остаются как есть.
    assert_eq!(line, "\"a\\\"b\\\\c\\x09line\" \"-\" \"one\" \"-\"");

    let template = parse_template("$http_x_canary", false, &known()).unwrap();
    let line = req.expand_log(&template, LogEscape::None).unwrap();
    assert_eq!(line, "a\"b\\c\tline");

    let mut json_req = Req::from_parts(
        Parts {
            method: "GET".into(),
            ..Parts::default()
        },
        HeaderMap::new(),
        &http,
    );
    // Значение с переводом строки и управляющим байтом нельзя положить в
    // HeaderValue, поэтому подставляем его как уже присвоенную переменную.
    json_req
        .assigned
        .insert("http_x_json".into(), "q\"\\\n\u{1}привет".into());
    let template = parse_template("$http_x_json", false, &known()).unwrap();
    let line = json_req.expand_log(&template, LogEscape::Json).unwrap();
    assert_eq!(line, "q\\\"\\\\\\n\\u0001привет");
}

#[test]
fn combined_template_renders_without_secrets() {
    use crate::config::COMBINED_LOG_FORMAT;
    let http = HttpVars::default();
    let mut req = phase_req(&http, false);
    req.set_access(AccessValues {
        status: 200,
        request_time: Duration::from_millis(12),
        body_bytes_sent: 2,
        bytes_sent: 120,
        sent_headers: HeaderMap::new(),
    });
    let template = parse_template(COMBINED_LOG_FORMAT, false, &known()).unwrap();
    let line = req.expand_log(&template, LogEscape::Default).unwrap();
    assert!(line.starts_with("203.0.113.5 - alice ["), "{line}");
    assert!(
        line.contains("\"GET /path?a=1&b=2 HTTP/1.1\" 200 2 \"-\" \"-\""),
        "{line}"
    );
    assert!(!line.contains("YWxpY2U6c2VjcmV0"), "{line}");
    assert!(!line.contains("Session=first"), "{line}");
    assert!(!line.contains("secret"), "{line}");
}

fn secure_req<'a>(http: &'a HttpVars, uri: &str, args: &str, policy: &str, md5: &str) -> Req<'a> {
    let mut req = phase_req(http, false);
    req.uri = uri.to_string();
    req.args = args.to_string();
    req.request_uri = if args.is_empty() {
        uri.to_string()
    } else {
        format!("{uri}?{args}")
    };
    req.set_secure(Some(SecureLink {
        expires: parse_template(policy, false, &known()).unwrap(),
        md5: parse_template(md5, false, &known()).unwrap(),
    }));
    req
}

#[test]
fn secure_link_known_md5_vectors_and_expiry() {
    let http = HttpVars::default();
    let hash = "XUFAKrxLKna5cZ2REBfFkg"; // MD5("hello"), base64url без '='.
    let base = format!("md5={hash}");

    let mut req = secure_req(&http, "/file", &base, "$arg_md5", "hello");
    assert_eq!(req.get("secure_link"), "1");
    assert_eq!(req.get("secure_link_expires"), "");

    let valid = format!("{base}&expires=4102444800");
    let mut req = secure_req(&http, "/file", &valid, "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "1");
    assert_eq!(req.get("secure_link_expires"), "4102444800");

    let expired = format!("{base}&expires=1");
    let mut req = secure_req(&http, "/file", &expired, "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "0");
    assert_eq!(req.get("secure_link_expires"), "1");

    // Неверный хеш — пусто, но срок в nginx уже известен.
    let bad = "md5=bad&expires=4102444800";
    let mut req = secure_req(&http, "/file", bad, "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "4102444800");

    let malformed = format!("{base}&expires=not-a-time");
    let mut req = secure_req(&http, "/file", &malformed, "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "");

    let mut req = secure_req(&http, "/file", "", "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "");
}

#[test]
fn secure_link_md5_expands_expires_uri_and_remote_addr() {
    let http = HttpVars::default();
    let expires = "4102444800";
    let source = format!("{expires}/files/note.txt203.0.113.5 secret");
    let hash = crate::extra::md5_base64url(source.as_bytes());
    let args = format!("md5={hash}&expires={expires}");
    let mut req = secure_req(
        &http,
        "/files/note.txt",
        &args,
        "$arg_md5,$arg_expires",
        "$secure_link_expires$uri$remote_addr secret",
    );
    assert_eq!(req.get("secure_link_expires"), expires);
    assert_eq!(req.get("secure_link"), "1");

    // Без срока в аргументах даёт валидную ссылку без истечения.
    let hash = crate::extra::md5_base64url(b"hello");
    let args = format!("md5={hash}");
    let mut req = secure_req(&http, "/files/note.txt", &args, "$arg_md5", "hello");
    assert_eq!(req.get("secure_link"), "1");
    assert_eq!(req.get("secure_link_expires"), "");
}

#[test]
fn secure_link_constant_hash_matches_md5_expression() {
    let http = HttpVars::default();
    let hash = "XUFAKrxLKna5cZ2REBfFkg"; // MD5("hello"), base64url без '='.

    let mut req = secure_req(&http, "/file", "", hash, "hello");
    assert_eq!(req.get("secure_link"), "1");
    assert_eq!(req.get("secure_link_expires"), "");

    let with_expiry = format!("{hash},4102444800");
    let mut req = secure_req(&http, "/file", "", &with_expiry, "hello");
    assert_eq!(req.get("secure_link"), "1");
    assert_eq!(req.get("secure_link_expires"), "4102444800");

    let mut req = secure_req(&http, "/file", "", "AAAAAAAAAAAAAAAAAAAAAA", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "");
}

#[test]
fn secure_link_hash_longer_than_24_is_empty() {
    let http = HttpVars::default();
    let hash = "XUFAKrxLKna5cZ2REBfFkg";
    // 22 символа валидного хеша плюс хвост: длина > 24, даже если префикс декодируется.
    let long = format!("{hash}AAA");
    assert!(long.len() > 24, "{long}");

    let args = format!("md5={long}");
    let mut req = secure_req(&http, "/file", &args, "$arg_md5", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "");

    // Срок разбирается до проверки длины хеша: expires остаётся, $secure_link пуст.
    let args = format!("md5={long}&expires=4102444800");
    let mut req = secure_req(&http, "/file", &args, "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "4102444800");
}

#[test]
fn secure_link_expiry_zero_is_not_found() {
    let http = HttpVars::default();
    let hash = "XUFAKrxLKna5cZ2REBfFkg";
    let args = format!("md5={hash}&expires=0");
    let mut req = secure_req(&http, "/file", &args, "$arg_md5,$arg_expires", "hello");
    assert_eq!(req.get("secure_link"), "");
    assert_eq!(req.get("secure_link_expires"), "");
}

#[test]
fn fastcgi_index_split_and_no_match_values() {
    let policy = FastcgiPolicy {
        index: Some("index.php".into()),
        split: Some(regex::Regex::new(r"^(.+?\.php)(/.*)$").unwrap()),
    };
    assert_eq!(
        policy.values("/"),
        ("/index.php".to_string(), String::new())
    );
    assert_eq!(
        policy.values("/app.php/extra"),
        ("/app.php".to_string(), "/extra".to_string())
    );
    assert_eq!(
        policy.values("/other.txt"),
        ("/other.txt".to_string(), String::new())
    );
    assert_eq!(
        policy.values("/dir/"),
        ("/dir/index.php".to_string(), String::new())
    );

    let http = HttpVars::default();
    let mut req = phase_req(&http, false);
    req.uri = "/app.php/extra".into();
    req.set_fastcgi(Some(policy.clone()));
    assert_eq!(req.get("fastcgi_script_name"), "/app.php");
    assert_eq!(req.get("fastcgi_path_info"), "/extra");
    req.uri = "/missing.txt".into();
    assert_eq!(req.get("fastcgi_script_name"), "/missing.txt");
    assert_eq!(req.get("fastcgi_path_info"), "");
    req.set_fastcgi(None);
    assert_eq!(req.get("fastcgi_script_name"), "");
    assert_eq!(req.get("fastcgi_path_info"), "");
}

fn simple_status() -> ReturnTo {
    ReturnTo {
        status: 200,
        text: Template::literal("hit"),
        body: true,
    }
}

#[test]
fn rewrite_query_rules_follow_nginx() {
    assert_eq!(
        accept_rewritten("/new", "a=1", false).unwrap(),
        ("/new".to_string(), "a=1".to_string())
    );
    assert_eq!(
        accept_rewritten("/new?x=1", "a=1", false).unwrap(),
        ("/new".to_string(), "x=1&a=1".to_string())
    );
    assert_eq!(
        accept_rewritten("/new?x=1", "a=1", true).unwrap(),
        ("/new".to_string(), "x=1".to_string())
    );
    assert_eq!(
        accept_rewritten("/new", "a=1", true).unwrap(),
        ("/new".to_string(), String::new())
    );
    assert_eq!(redirect_target("/new", "a=1", false).unwrap(), "/new?a=1");
    assert_eq!(
        redirect_target("/new?x=1", "a=1", false).unwrap(),
        "/new?x=1&a=1"
    );
    assert_eq!(
        redirect_target("/new?x=1", "a=1", true).unwrap(),
        "/new?x=1"
    );
    assert_eq!(redirect_target("/new", "a=1", true).unwrap(), "/new");
}

#[test]
fn document_root_and_request_filename_follow_root_and_alias() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, false);
    let root = |path: &str| {
        Some((
            FileBase::Root(std::path::PathBuf::from(path)),
            LocationKind::Prefix {
                path: "/".into(),
                skip_regex: false,
            },
        ))
    };
    req.set_document_root(root("/srv/www"));
    assert_eq!(req.get("document_root"), "/srv/www");
    assert_eq!(req.get("request_filename"), "/srv/www/path");

    let alias_prefix = |base: &str, prefix: &str| {
        Some((
            FileBase::Alias(std::path::PathBuf::from(base)),
            LocationKind::Prefix {
                path: prefix.into(),
                skip_regex: false,
            },
        ))
    };
    req.uri = "/i/x".into();
    req.set_document_root(alias_prefix("/data/w3/", "/i/"));
    assert_eq!(req.get("document_root"), "/data/w3/");
    assert_eq!(req.get("request_filename"), "/data/w3/x");
    req.set_document_root(alias_prefix("/data/w3", "/i"));
    assert_eq!(req.get("request_filename"), "/data/w3/x");
    req.uri = "/exact".into();
    req.set_document_root(Some((
        FileBase::Alias(std::path::PathBuf::from("/data/file")),
        LocationKind::Exact("/exact".into()),
    )));
    assert_eq!(req.get("request_filename"), "/data/file");

    // dot-segment/двоеточие в URI не должны давать stat за пределами root
    req.set_document_root(root("/srv/www"));
    for uri in ["/../secret", "/a/../secret", "/a\\..\\secret", "/C:/secret"] {
        req.uri = uri.into();
        assert_eq!(req.get("request_filename"), "", "{uri}");
    }
    req.set_document_root(None);
    assert_eq!(req.get("document_root"), "");
    assert_eq!(req.get("request_filename"), "");
}

#[test]
fn stock_fastcgi_variables_are_aliases_and_server_metadata() {
    let http = HttpVars::default();
    let root = |path: &str| {
        Some((
            FileBase::Root(std::path::PathBuf::from(path)),
            LocationKind::Prefix {
                path: "/".into(),
                skip_regex: false,
            },
        ))
    };

    for name in [
        "query_string",
        "server_protocol",
        "nginx_version",
        "request_scheme",
        "realpath_root",
    ] {
        assert!(
            crate::vars::is_builtin(name),
            "$name must be accepted as a stock nginx variable"
        );
    }

    let mut req = phase_req(&http, true);
    // $query_string is exactly $args, including after a rewrite changes args.
    assert_eq!(req.get("query_string"), req.get("args"));
    assert_eq!(req.get("query_string"), "a=1&b=2");
    req.args = "changed=1".into();
    assert_eq!(req.get("query_string"), "changed=1");
    assert_eq!(req.get("args"), "changed=1");

    // $request_scheme is a pure alias of $scheme.
    assert_eq!(req.get("request_scheme"), "https");
    let mut plain = phase_req(&http, false);
    assert_eq!(plain.get("request_scheme"), "http");
    plain.scheme = "ws".into();
    assert_eq!(plain.get("request_scheme"), "ws");

    // $server_protocol mirrors the request line's protocol version: nginx
    // reports HTTP/2 as HTTP/2.0, and that is what Parts.protocol carries.
    assert_eq!(req.get("server_protocol"), "HTTP/1.1");
    req.protocol = "HTTP/1.0".into();
    assert_eq!(req.get("server_protocol"), "HTTP/1.0");
    req.protocol = "HTTP/2.0".into();
    assert_eq!(req.get("server_protocol"), "HTTP/2.0");

    // $nginx_version is nginr's own product version (no deceptive nginx
    // version): SERVER_SOFTWARE from stock fastcgi_params therefore becomes
    // "nginx/<nginr package version>".
    assert_eq!(req.get("nginx_version"), env!("CARGO_PKG_VERSION"));
    assert_eq!(req.get("pid"), std::process::id().to_string());
    assert_eq!(req.get("hostname"), crate::config::system_hostname());
    let software = parse_template("nginx/$nginx_version", false, &known()).unwrap();
    assert_eq!(
        req.expand(&software).unwrap(),
        format!("nginx/{}", env!("CARGO_PKG_VERSION"))
    );

    // $realpath_root resolves symlinks of an existing document root and
    // falls back to the textual $document_root when it does not exist.
    let dir = tempfile::tempdir().unwrap();
    let real_root = dir.path().join("real");
    std::fs::create_dir(&real_root).unwrap();
    #[cfg(unix)]
    let link_root = {
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(real_root.as_path(), link.as_path()).unwrap();
        link
    };
    #[cfg(not(unix))]
    let link_root = real_root.clone();
    req.set_document_root(root(&link_root.to_string_lossy()));
    let expected = std::fs::canonicalize(&real_root).unwrap();
    assert_eq!(req.get("realpath_root"), expected.to_string_lossy());
    assert_eq!(
        req.get("document_root"),
        link_root.to_string_lossy().into_owned(),
        "$document_root keeps the configured (unresolved) path"
    );

    let missing = dir.path().join("missing-root");
    req.set_document_root(root(&missing.to_string_lossy()));
    assert_eq!(
        req.get("realpath_root"),
        missing.to_string_lossy().into_owned()
    );
    req.set_document_root(None);
    assert_eq!(req.get("realpath_root"), "");
}

#[test]
fn rewrite_flags_captures_and_query_rules_runtime() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, false);
    let op = Op::Rewrite {
        pattern: compile_pattern("^/pa(th)$", false).unwrap(),
        replacement: parse_template("/new?x=$1", true, &known()).unwrap(),
        flag: RewriteFlag::Last,
        drop_args: false,
        auto_redirect: false,
    };
    assert!(matches!(
        run_ops(std::slice::from_ref(&op), &mut req, false),
        Effect::Last
    ));
    assert_eq!(req.uri, "/new");
    assert_eq!(req.args, "x=th&a=1&b=2");
    assert_eq!(req.request_uri, "/path?a=1&b=2");
    assert!(req.internal_request);
    assert_eq!(req.get("uri"), "/new");
    assert_eq!(req.get("args"), "x=th&a=1&b=2");
    assert_eq!(req.get("is_args"), "?");

    // trailing '?' снимается при разборе: старые args отбрасываются
    let mut req = phase_req(&http, false);
    let op = Op::Rewrite {
        pattern: compile_pattern("^/pa(th)$", false).unwrap(),
        replacement: parse_template("/throw?y=$1", true, &known()).unwrap(),
        flag: RewriteFlag::Break,
        drop_args: true,
        auto_redirect: false,
    };
    assert!(matches!(run_ops(&[op], &mut req, false), Effect::Break));
    assert_eq!((req.uri.as_str(), req.args.as_str()), ("/throw", "y=th"));

    // redirect: ? остаётся в URL, старые args дописываются через &/?
    let mut req = phase_req(&http, false);
    let op = Op::Rewrite {
        pattern: compile_pattern("^/pa(th)$", false).unwrap(),
        replacement: parse_template("/show?user=$1", true, &known()).unwrap(),
        flag: RewriteFlag::Redirect,
        drop_args: false,
        auto_redirect: false,
    };
    assert!(matches!(
        run_ops(&[op], &mut req, false),
        Effect::Redirect { status: 302 }
    ));
    assert_eq!(req.redirect_location, "/show?user=th&a=1&b=2");

    // автоматический redirect для абсолютного URL без флага
    let mut req = phase_req(&http, false);
    let op = Op::Rewrite {
        pattern: compile_pattern("^/pa(th)$", false).unwrap(),
        replacement: parse_template("https://example.test/$1", true, &known()).unwrap(),
        flag: RewriteFlag::Last,
        drop_args: false,
        auto_redirect: true,
    };
    assert!(matches!(
        run_ops(&[op], &mut req, false),
        Effect::Redirect { status: 302 }
    ));
    assert_eq!(req.redirect_location, "https://example.test/th?a=1&b=2");
}

#[test]
fn condition_truthiness_regex_captures_and_file_tests() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, false);
    let body = vec![Op::Return(simple_status())];
    let truthy = Op::If {
        cond: Cond::Truthy {
            name: "arg_a".into(),
        },
        body: body.clone(),
    };
    assert!(matches!(
        run_ops(std::slice::from_ref(&truthy), &mut req, false),
        Effect::Body { status: 200 }
    ));
    req.args = "a=0&b=2".into();
    assert!(matches!(
        run_ops(std::slice::from_ref(&truthy), &mut req, false),
        Effect::Fallthrough
    ));
    req.args = "b=2".into();
    assert!(matches!(
        run_ops(std::slice::from_ref(&truthy), &mut req, false),
        Effect::Fallthrough
    ));
    req.args = "a=value&b=value".into();

    // "=" and "!=": правая часть — шаблон с переменными
    let eq = Cond::Eq {
        name: "arg_a".into(),
        value: parse_template("$arg_b", true, &known()).unwrap(),
    };
    assert!(cond_holds(&eq, &mut req).unwrap());
    let ne = Cond::Ne {
        name: "arg_a".into(),
        value: parse_template("$arg_b", true, &known()).unwrap(),
    };
    assert!(!cond_holds(&ne, &mut req).unwrap());
    req.args = "a=value&b=other".into();
    assert!(cond_holds(&ne, &mut req).unwrap());
    assert!(!cond_holds(&eq, &mut req).unwrap());

    // ~ vs ~* и отрицания с сохранением регистра
    let re = |pattern: &str, icase: bool, negate: bool| Cond::Re {
        name: "uri".into(),
        pattern: compile_pattern(pattern, icase).unwrap(),
        negate,
    };
    req.uri = "/path".into();
    assert!(cond_holds(&re("^/pa(th)$", false, false), &mut req).unwrap());
    assert!(!cond_holds(&re("^/PA(TH)$", false, false), &mut req).unwrap());
    assert!(cond_holds(&re("^/PA(TH)$", true, false), &mut req).unwrap());
    // !~ case-sensitive: /path не совпадает с ^/PA, значит истинно
    assert!(cond_holds(&re("^/PA", false, true), &mut req).unwrap());
    // !~* case-insensitive: /path совпадает с ^/PA, значит ложно
    assert!(!cond_holds(&re("^/PA", true, true), &mut req).unwrap());

    // захваты regex-условия доступны в теле if через $1
    let mut req = phase_req(&http, false);
    req.uri = "/cap/abc-42".into();
    let cond = Cond::Re {
        name: "uri".into(),
        pattern: compile_pattern("^/cap/([a-z]+)-([0-9]+)$", false).unwrap(),
        negate: false,
    };
    let ops = vec![Op::If {
        cond,
        body: vec![
            Op::Set {
                name: "cap_a".into(),
                value: parse_template("$1", true, &known()).unwrap(),
            },
            Op::Set {
                name: "cap_b".into(),
                value: parse_template("$2", true, &known()).unwrap(),
            },
        ],
    }];
    assert!(matches!(
        run_ops(&ops, &mut req, false),
        Effect::Fallthrough
    ));
    assert_eq!(req.get("cap_a"), "abc");
    assert_eq!(req.get("cap_b"), "42");

    // файловые проверки: file/dir/exists/exec и отрицания
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("file.txt");
    let sub = dir.path().join("sub");
    let missing = dir.path().join("missing");
    std::fs::write(&file, b"x").unwrap();
    std::fs::create_dir(&sub).unwrap();
    let file = file.display().to_string();
    let sub_text = sub.display().to_string();
    let missing_text = missing.display().to_string();
    let path_cond = |op: FileTest, path: &str, negate: bool| Cond::File {
        op,
        path: Template::literal(path),
        negate,
    };
    assert!(cond_holds(&path_cond(FileTest::File, &file, false), &mut req).unwrap());
    assert!(!cond_holds(&path_cond(FileTest::Dir, &file, false), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::Dir, &sub_text, false), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::Exists, &sub_text, false), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::Exists, &file, false), &mut req).unwrap());
    assert!(!cond_holds(&path_cond(FileTest::Exists, &missing_text, false), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::File, &missing_text, true), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::Dir, &missing_text, true), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::Exists, &missing_text, true), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::Exec, &missing_text, true), &mut req).unwrap());
    assert!(!cond_holds(&path_cond(FileTest::File, "", false), &mut req).unwrap());
    assert!(cond_holds(&path_cond(FileTest::File, "", true), &mut req).unwrap());

    // шаблон в пути файлового условия раскрывается
    req.set_document_root(Some((
        FileBase::Root(dir.path().to_path_buf()),
        LocationKind::Prefix {
            path: "/".into(),
            skip_regex: false,
        },
    )));
    req.uri = "/file.txt".into();
    let cond = Cond::File {
        op: FileTest::File,
        path: parse_template("$request_filename", true, &known()).unwrap(),
        negate: false,
    };
    assert!(cond_holds(&cond, &mut req).unwrap());
    req.uri = "/../file.txt".into();
    assert!(!cond_holds(&cond, &mut req).unwrap());
}

#[test]
fn rewrite_log_emits_sanitized_diagnostic_only_when_enabled() {
    use std::io;
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Capture(std::sync::Arc<Mutex<Vec<u8>>>);
    struct Writer<'a>(std::sync::MutexGuard<'a, Vec<u8>>);
    impl io::Write for Writer<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = Writer<'a>;
        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.0.lock().unwrap())
        }
    }

    let http = HttpVars::default();
    let make = || {
        let mut req = phase_req(&http, false);
        req.args = "token=supersecret&b=2".into();
        let op = Op::Rewrite {
            pattern: compile_pattern("^/path$", false).unwrap(),
            replacement: parse_template("/out?token=$arg_token", true, &known()).unwrap(),
            flag: RewriteFlag::Last,
            drop_args: false,
            auto_redirect: false,
        };
        (req, op)
    };

    // rewrite_log off (false): ни одного события
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let (mut req, op) = make();
    tracing::subscriber::with_default(subscriber, || {
        let _ = run_ops(&[op], &mut req, false);
    });
    assert!(capture.0.lock().unwrap().is_empty());

    // rewrite_log on: диагностика с путём, но без query/секрета
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let (mut req, op) = make();
    tracing::subscriber::with_default(subscriber, || {
        let _ = run_ops(&[op], &mut req, true);
    });
    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("rewrite"), "{text}");
    assert!(text.contains("rewrite:"), "{text}");
    assert!(text.contains("/path"), "{text}");
    assert!(text.contains("/out"), "{text}");
    assert!(text.contains("last"), "{text}");
    assert!(!text.contains("supersecret"), "{text}");
    assert!(!text.contains("b=2"), "{text}");
    assert!(!text.contains("token="), "{text}");

    // не-безопасная переменная в PATH цели тоже не раскрывается в лог
    let capture = Capture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let mut req = phase_req(&http, false);
    req.args = "token=supersecret".into();
    let op = Op::Rewrite {
        pattern: compile_pattern("^/path$", false).unwrap(),
        replacement: parse_template("/out/$arg_token", true, &known()).unwrap(),
        flag: RewriteFlag::Break,
        drop_args: false,
        auto_redirect: false,
    };
    tracing::subscriber::with_default(subscriber, || {
        let _ = run_ops(&[op], &mut req, true);
    });
    let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(text.contains("<redacted>"), "{text}");
    assert!(!text.contains("supersecret"), "{text}");
}

fn geo_req<'a>(http: &'a HttpVars, remote: &str, forwarded: Option<&str>) -> Req<'a> {
    let mut headers = HeaderMap::new();
    if let Some(value) = forwarded {
        headers.insert("x-forwarded-for", value.parse().unwrap());
    }
    Req::from_parts(
        Parts {
            uri: "/".into(),
            request_uri: "/".into(),
            host: "h".into(),
            remote_addr: remote.into(),
            scheme: "http".into(),
            method: "GET".into(),
            server_name: "h".into(),
            ..Parts::default()
        },
        headers,
        http,
    )
}

fn sample_geo(proxies: Vec<crate::access::Net>, proxy_recursive: bool) -> Geo {
    Geo {
        source: "remote_addr".into(),
        dest: "from_geo".into(),
        default: Template::literal("default"),
        rules: vec![
            (
                crate::access::parse_net("10.0.0.0/8").unwrap(),
                Template::literal("internal"),
            ),
            (
                crate::access::parse_net("203.0.113.0/24").unwrap(),
                Template::literal("client"),
            ),
            (
                crate::access::parse_net("192.0.2.0/24").unwrap(),
                Template::literal("hop"),
            ),
            (
                crate::access::parse_net("127.0.0.1").unwrap(),
                Template::literal("local"),
            ),
        ],
        ranges: Vec::new(),
        ranges_mode: false,
        volatile: false,
        proxies,
        proxy_recursive,
    }
}

#[test]
fn hostname_and_pid_expand() {
    let http = HttpVars::default();
    let mut req = phase_req(&http, false);
    assert_eq!(req.get("hostname"), crate::config::system_hostname());
    assert_eq!(req.get("pid"), std::process::id().to_string());
    let template = parse_template("$hostname $pid", false, &known()).unwrap();
    assert_eq!(
        req.expand(&template).unwrap(),
        format!(
            "{} {}",
            crate::config::system_hostname(),
            std::process::id()
        )
    );
}

#[test]
fn geo_without_proxy_ignores_forwarded_for() {
    let http = HttpVars {
        geos: vec![sample_geo(Vec::new(), false)],
        ..HttpVars::default()
    };
    let mut req = geo_req(&http, "10.1.2.3", Some("203.0.113.5"));
    assert_eq!(req.get("from_geo"), "internal");
}

#[test]
fn geo_proxy_uses_forwarded_for_when_remote_is_trusted() {
    let http = HttpVars {
        geos: vec![sample_geo(
            vec![crate::access::parse_net("127.0.0.1").unwrap()],
            false,
        )],
        ..HttpVars::default()
    };
    let mut trusted = geo_req(&http, "127.0.0.1", Some("203.0.113.5"));
    assert_eq!(trusted.get("from_geo"), "client");
    let mut missing = geo_req(&http, "127.0.0.1", None);
    assert_eq!(missing.get("from_geo"), "local");
}

#[test]
fn geo_proxy_ignores_forwarded_for_when_remote_is_untrusted() {
    let http = HttpVars {
        geos: vec![sample_geo(
            vec![crate::access::parse_net("127.0.0.1").unwrap()],
            false,
        )],
        ..HttpVars::default()
    };
    let mut req = geo_req(&http, "10.1.2.3", Some("203.0.113.5"));
    assert_eq!(req.get("from_geo"), "internal");
}

#[test]
fn geo_proxy_recursive_walks_the_forwarded_chain() {
    let proxies = vec![
        crate::access::parse_net("127.0.0.1").unwrap(),
        crate::access::parse_net("192.0.2.0/24").unwrap(),
    ];
    let chain = "203.0.113.5, 192.0.2.9, 127.0.0.1";

    let one_hop = HttpVars {
        geos: vec![sample_geo(proxies.clone(), false)],
        ..HttpVars::default()
    };
    let mut req = geo_req(&one_hop, "127.0.0.1", Some(chain));
    assert_eq!(req.get("from_geo"), "local");

    let recursive = HttpVars {
        geos: vec![sample_geo(proxies, true)],
        ..HttpVars::default()
    };
    let mut req = geo_req(&recursive, "127.0.0.1", Some(chain));
    assert_eq!(req.get("from_geo"), "client");
}
