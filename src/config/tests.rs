use std::path::Path;
use std::time::Duration;

use super::*;
use tracing_subscriber::layer::SubscriberExt;

fn valid() -> String {
    "\
listen = \"127.0.0.1:9\"
max_connections = 1024
max_header_bytes = 8192
max_body_bytes = 1048576
read_timeout_secs = 60
write_timeout_secs = 60
shutdown_timeout_secs = 30
"
    .to_string()
}

#[test]
fn accepts_example_shape() {
    let config = parse(&valid()).unwrap();
    assert_eq!(config.max_connections, 1024);
    assert_eq!(config.max_header_bytes, 8192);
    assert_eq!(config.max_body_bytes, 1_048_576);
    assert_eq!(config.max_response_body_bytes, 1_048_576);
    assert_eq!(config.read_timeout, Duration::from_secs(60));
    assert_eq!(config.listen.port(), 9);
    assert!(config.sites.is_empty());
}

#[test]
fn accepts_root_and_alias_separately() {
    let rooted = parse(&(valid() + "root = \"public\"\n")).unwrap();
    assert!(matches!(
        &rooted.sites[0].locations[0].files.as_ref().unwrap().base,
        FileBase::Root(path) if path.ends_with("public")
    ));
    let aliased = parse(&(valid() + "alias = \"public\"\n")).unwrap();
    assert!(matches!(
        aliased.sites[0].locations[0].files.as_ref().unwrap().base,
        FileBase::Alias(_)
    ));
}

#[test]
fn rejects_pcre_backreference() {
    for pattern in [
        "(a)\\\\1",
        "(?P<name>a)(?P=name)",
        "(a)\\\\k<name>",
        "(a)\\\\g{1}",
    ] {
        let text = format!(
            "{}\n[[server]]\ndefault = true\nroot = \"public\"\n[[server.location]]\nregex = \"{pattern}\"\n",
            valid()
        );
        let err = parse(&text).unwrap_err();
        assert!(
            matches!(err, ConfigError::Invalid(ref message) if message.contains("обратная ссылка")),
            "{pattern} -> {err}"
        );
    }
    let literal = valid()
        + "[[server]]\ndefault = true\nroot = \"public\"\n[[server.location]]\nregex = \"\\\\\\\\1\"\n";
    assert!(parse(&literal).is_ok(), "экранированный слеш и цифра");
}

#[test]
fn rejects_duplicate_server_names_and_two_defaults() {
    let dup = valid()
        + "[[server]]\nnames = [\"A.Test\"]\nroot = \"a\"\n[[server]]\nnames = [\"a.test\"]\nroot = \"b\"\n";
    assert!(matches!(parse(&dup), Err(ConfigError::Invalid(_))));
    let defaults = valid()
        + "[[server]]\ndefault = true\nroot = \"a\"\n[[server]]\ndefault = true\nroot = \"b\"\n";
    assert!(matches!(parse(&defaults), Err(ConfigError::Invalid(_))));
}

#[test]
fn rejects_root_together_with_alias() {
    let text = valid() + "root = \"a\"\nalias = \"b\"\n";
    assert!(matches!(parse(&text), Err(ConfigError::Invalid(_))));
}

#[test]
fn rejects_index_escape_and_bad_try_files() {
    let index = valid() + "root = \"public\"\nindex = [\"../x\"]\n";
    assert!(matches!(parse(&index), Err(ConfigError::Invalid(_))));
    let try_files = valid() + "root = \"public\"\ntry_files = [\"=999\"]\n";
    assert!(matches!(parse(&try_files), Err(ConfigError::Invalid(_))));
    let page = valid() + "root = \"public\"\n[error_page]\n404 = \"/../x\"\n";
    assert!(matches!(parse(&page), Err(ConfigError::Invalid(_))));
}

#[test]
fn rejects_unknown_key() {
    let text = valid() + "extra = 1\n";
    let err = parse(&text).unwrap_err();
    assert!(matches!(err, ConfigError::Parse(_)), "{err}");
}

#[test]
fn rejects_missing_limit() {
    let text = "listen = \"127.0.0.1:9\"\n";
    assert!(matches!(parse(text), Err(ConfigError::Parse(_))));
}

#[test]
fn rejects_zero_and_over_cap() {
    for (needle, replacement) in [
        ("max_connections = 1024", "max_connections = 0"),
        ("max_connections = 1024", "max_connections = 1048577"),
        ("max_header_bytes = 8192", "max_header_bytes = 1023"),
        ("max_header_bytes = 8192", "max_header_bytes = 1048577"),
        ("max_body_bytes = 1048576", "max_body_bytes = 0"),
        ("max_body_bytes = 1048576", "max_body_bytes = 1073741825"),
        ("read_timeout_secs = 60", "read_timeout_secs = 0"),
        ("write_timeout_secs = 60", "write_timeout_secs = 601"),
        ("shutdown_timeout_secs = 30", "shutdown_timeout_secs = 601"),
    ] {
        let text = valid().replace(needle, replacement);
        assert!(
            matches!(parse(&text), Err(ConfigError::Invalid(_))),
            "{replacement}"
        );
    }
}

#[test]
fn rejects_bad_listen() {
    let text = valid().replace("127.0.0.1:9", "not-an-address");
    assert!(matches!(parse(&text), Err(ConfigError::Invalid(_))));
}

fn slash(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

#[test]
fn error_log_writes_level_filtered_nginx_lines_to_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("error.log");
    let file = LogFile::open(&path).unwrap();
    let log = ErrorLog {
        target: ErrorLogTarget::File(file),
        level: LogLevel::Warn,
    };
    log.write(LogLevel::Error, "boom-message");
    log.write(LogLevel::Info, "ignored-message");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("[error]"), "{text}");
    assert!(text.contains("boom-message"), "{text}");
    assert!(!text.contains("ignored-message"), "{text}");
    assert!(text.ends_with('\n'), "{text}");
    // off не пишет ничего и не падает.
    let off = ErrorLog::off();
    off.write(LogLevel::Emerg, "nope");
    // Уровни nginx разбираются, регистр — нет (как в nginx).
    for (name, level) in [
        ("debug", LogLevel::Debug),
        ("info", LogLevel::Info),
        ("notice", LogLevel::Notice),
        ("warn", LogLevel::Warn),
        ("error", LogLevel::Error),
        ("crit", LogLevel::Crit),
        ("alert", LogLevel::Alert),
        ("emerg", LogLevel::Emerg),
    ] {
        assert_eq!(LogLevel::parse(name), Some(level));
    }
    assert_eq!(LogLevel::parse("ERROR"), None);
}

#[test]
fn error_log_layer_mirrors_tracing_and_skips_access_target() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("error.log");
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "error_log \"{}\" info;\nevents {{}}\nhttp {{ server {{ listen 127.0.0.1:9; root t; }} }}\n",
            slash(&path)
        ),
    )
    .unwrap();
    let config = load(&conf).unwrap();
    let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::error!(target: "compat", "boom-file");
        tracing::info!(target: "rewrite", "info-file");
        tracing::debug!(target: "rewrite", "debug-ignored");
        tracing::info!(target: "access", "access-event");
    });
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("[error]"), "{text}");
    assert!(text.contains("boom-file"), "{text}");
    assert!(text.contains("[info]"), "{text}");
    assert!(text.contains("info-file"), "{text}");
    assert!(!text.contains("debug-ignored"), "{text}");
    assert!(!text.contains("access-event"), "{text}");
}

#[tokio::test]
async fn request_error_log_overrides_global_layer_for_the_task() {
    let dir = tempfile::tempdir().unwrap();
    let global = dir.path().join("global.log");
    let local = dir.path().join("local.log");
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "error_log \"{}\" info;\nevents {{}}\nhttp {{ server {{ listen 127.0.0.1:9; root t; }} }}\n",
            slash(&global)
        ),
    )
    .unwrap();
    let config = load(&conf).unwrap();
    let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
    let _guard = tracing::subscriber::set_default(subscriber);
    let local_log = ErrorLog {
        target: ErrorLogTarget::File(LogFile::open(&local).unwrap()),
        level: LogLevel::Warn,
    };
    with_request_error_log(Some(local_log), async {
        tracing::error!(target: "test", "local-event");
        tracing::info!(target: "test", "local-info-ignored");
    })
    .await;
    tracing::error!(target: "test", "global-event");
    let local_text = std::fs::read_to_string(&local).unwrap();
    assert!(local_text.contains("local-event"), "{local_text}");
    assert!(!local_text.contains("local-info-ignored"), "{local_text}");
    assert!(!local_text.contains("global-event"), "{local_text}");
    let global_text = std::fs::read_to_string(&global).unwrap();
    assert!(global_text.contains("global-event"), "{global_text}");
    assert!(!global_text.contains("local-event"), "{global_text}");
}

#[test]
fn syslog_server_parser_matches_nginx_url_forms() {
    assert_eq!(
        SyslogServer::parse("127.0.0.1").unwrap(),
        SyslogServer::Inet("127.0.0.1:514".parse().unwrap())
    );
    assert_eq!(
        SyslogServer::parse("127.0.0.1:1514").unwrap(),
        SyslogServer::Inet("127.0.0.1:1514".parse().unwrap())
    );
    assert_eq!(
        SyslogServer::parse("[2001:db8::1]").unwrap(),
        SyslogServer::Inet("[2001:db8::1]:514".parse().unwrap())
    );
    assert_eq!(
        SyslogServer::parse("[2001:db8::1]:12345").unwrap(),
        SyslogServer::Inet("[2001:db8::1]:12345".parse().unwrap())
    );
    // Имя хоста разрешается при разборе конфига; порт сохраняется, адрес
    // loopback (localhost может дать 127.0.0.1 или ::1 — оба допустимы).
    match SyslogServer::parse("localhost:1514").unwrap() {
        SyslogServer::Inet(address) => {
            assert_eq!(address.port(), 1514);
            assert!(address.ip().is_loopback());
        }
        #[cfg(unix)]
        other => panic!("expected inet address, got {other:?}"),
    }
    match SyslogServer::parse("localhost").unwrap() {
        SyslogServer::Inet(address) => assert_eq!(address.port(), 514),
        #[cfg(unix)]
        other => panic!("expected inet address, got {other:?}"),
    }
    for bad in [
        "",
        ":",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:abc",
        "127.0.0.1:+80",
        "127.0.0.1/x",
        "127.0.0.1?x",
        "[::1",
        "[]",
        "[127.0.0.1]:514",
        "[::1]extra",
        "[::1]:0",
        "::1",
        "unix:",
    ] {
        assert!(SyslogServer::parse(bad).is_err(), "{bad:?}");
    }
}

#[cfg(unix)]
#[test]
fn syslog_server_parser_accepts_unix_domain_datagram_path() {
    assert_eq!(
        SyslogServer::parse("unix:/tmp/nginr-test.sock").unwrap(),
        SyslogServer::Unix(std::path::PathBuf::from("/tmp/nginr-test.sock"))
    );
    // ngx_parse_url сравнивает префикс unix: без учёта регистра.
    assert_eq!(
        SyslogServer::parse("UNIX:/tmp/nginr-test.sock").unwrap(),
        SyslogServer::Unix(std::path::PathBuf::from("/tmp/nginr-test.sock"))
    );
    assert!(SyslogServer::parse(&format!("unix:/{}", "a".repeat(120))).is_err());
}

#[cfg(not(unix))]
#[test]
fn syslog_unix_domain_socket_is_rejected_without_unix_domains() {
    assert!(SyslogServer::parse("unix:/tmp/nginr-test.sock").is_err());
}

#[test]
fn syslog_facilities_severities_and_rfc3164_header_follow_nginx() {
    for (code, name) in SYSLOG_FACILITIES.iter().enumerate() {
        assert_eq!(syslog_facility(name), Some(code as u8), "{name}");
    }
    for (code, name) in SYSLOG_SEVERITIES.iter().enumerate() {
        assert_eq!(syslog_severity(name), Some(code as u8), "{name}");
    }
    assert_eq!(SYSLOG_FACILITIES[23], "local7");
    assert_eq!(syslog_facility("syslog"), None);
    assert_eq!(syslog_facility("local8"), None);
    assert_eq!(syslog_facility("LOCAL0"), None);
    assert_eq!(syslog_facility(""), None);
    assert_eq!(syslog_severity("err"), None);
    assert_eq!(syslog_severity("warning"), None);
    assert_eq!(syslog_severity("ERROR"), None);
    assert_eq!(syslog_severity(""), None);

    let march = time::Date::from_calendar_date(2025, time::Month::March, 6)
        .unwrap()
        .with_hms(7, 8, 9)
        .unwrap()
        .assume_utc();
    let default = SyslogSink::new(
        SyslogServer::Inet("127.0.0.1:514".parse().unwrap()),
        23,
        6,
        "nginx".to_string(),
        false,
    );
    assert_eq!(default.priority(), 190);
    let hostname = default.hostname().expect("hostname").to_string();
    assert!(!hostname.is_empty());
    assert_eq!(
        default.render(march, "GET / HTTP/1.1"),
        format!("<190>Mar  6 07:08:09 {hostname} nginx: GET / HTTP/1.1")
    );

    let custom = SyslogSink::new(
        SyslogServer::Inet("127.0.0.1:514".parse().unwrap()),
        10,
        7,
        "Custom_Tag".to_string(),
        true,
    );
    assert_eq!(custom.priority(), 87);
    assert_eq!(custom.hostname(), None);
    assert_eq!(
        custom.render(march, "status=200"),
        "<87>Mar  6 07:08:09 Custom_Tag: status=200"
    );
    let december = time::Date::from_calendar_date(2025, time::Month::December, 16)
        .unwrap()
        .with_hms(23, 59, 58)
        .unwrap()
        .assume_utc();
    assert_eq!(
        custom.render(december, "x"),
        "<87>Dec 16 23:59:58 Custom_Tag: x"
    );
}
