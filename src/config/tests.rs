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
    assert_eq!(config.header_timeout, Duration::from_secs(60));
    assert_eq!(config.body_timeout, Duration::from_secs(60));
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
    let log = ErrorLog::single(ErrorLogTarget::File(file), LogLevel::Warn);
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
fn error_log_and_syslog_escape_cr_and_lf_in_messages() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("error.log");
    let file = LogFile::open(&path).unwrap();
    let log = ErrorLog::single(ErrorLogTarget::File(file), LogLevel::Info);
    log.write(LogLevel::Error, "first\rsecond\nthird");
    let text = std::fs::read_to_string(&path).unwrap();
    assert_eq!(text.lines().count(), 1, "{text:?}");
    assert!(text.contains("first\\rsecond\\nthird"), "{text:?}");

    let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let sink = Arc::new(SyslogSink::new(
        SyslogServer::parse(&format!("127.0.0.1:{port}")).unwrap(),
        23,
        6,
        "nginx".to_string(),
        true,
    ));
    ErrorLog::single(ErrorLogTarget::Syslog(sink.clone()), LogLevel::Error)
        .write(LogLevel::Error, "alert\r\nforged");
    let datagram = recv_syslog(&listener);
    assert!(
        !datagram.contains('\r') && !datagram.contains('\n'),
        "{datagram:?}"
    );
    assert!(datagram.ends_with("alert\\r\\nforged"), "{datagram:?}");

    let direct = sink.render(time::OffsetDateTime::UNIX_EPOCH, "a\nb\rc");
    assert!(direct.ends_with("a\\nb\\rc"), "{direct:?}");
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
    let local_log = ErrorLog::single(
        ErrorLogTarget::File(LogFile::open(&local).unwrap()),
        LogLevel::Warn,
    );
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

fn recv_syslog(socket: &std::net::UdpSocket) -> String {
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut buffer = vec![0u8; 8192];
    let size = socket.recv(&mut buffer).expect("syslog datagram");
    buffer.truncate(size);
    String::from_utf8(buffer).expect("syslog datagram is UTF-8")
}

fn assert_no_syslog(socket: &std::net::UdpSocket) {
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buffer = [0u8; 256];
    assert!(
        socket.recv(&mut buffer).is_err(),
        "unexpected syslog datagram"
    );
    socket
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
}

/// Отделить `<PRI>Mmm dd hh:mm:ss ` от остатка заголовка и сообщения.
fn split_syslog_header(datagram: &str) -> (u16, String) {
    assert!(
        !datagram.ends_with('\n'),
        "error_log syslog не добавляет перевод строки: {datagram:?}"
    );
    let (priority, rest) = datagram
        .strip_prefix('<')
        .expect("syslog PRI")
        .split_once('>')
        .expect("syslog PRI close");
    let priority: u16 = priority.parse().expect("numeric syslog PRI");
    assert!(rest.len() > 16, "short syslog header: {datagram:?}");
    let (_timestamp, rest) = rest.split_at(15);
    let rest = rest
        .strip_prefix(' ')
        .expect("space after syslog timestamp");
    (priority, rest.to_string())
}

#[test]
fn error_log_syslog_uses_event_severity_nginx_header_and_level_filter() {
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let sink = Arc::new(SyslogSink::new(
        SyslogServer::parse(&format!("127.0.0.1:{port}")).unwrap(),
        21, // local5
        7,  // severity=debug в пире...
        "Custom_Tag".to_string(),
        true,
    ));
    let log = ErrorLog::single(ErrorLogTarget::Syslog(sink.clone()), LogLevel::Debug);
    // ...но для error_log severity берётся из уровня события.
    let levels = [
        (LogLevel::Emerg, 0u16),
        (LogLevel::Alert, 1),
        (LogLevel::Crit, 2),
        (LogLevel::Error, 3),
        (LogLevel::Warn, 4),
        (LogLevel::Notice, 5),
        (LogLevel::Info, 6),
        (LogLevel::Debug, 7),
    ];
    for (level, severity) in levels {
        log.write(level, &format!("event-{}", level.as_str()));
        let datagram = recv_syslog(&listener);
        let (priority, rest) = split_syslog_header(&datagram);
        assert_eq!(priority, 21 * 8 + severity, "{level:?}: {datagram:?}");
        let message = rest
            .strip_prefix("Custom_Tag: ")
            .unwrap_or_else(|| panic!("tag/nohostname header expected: {rest:?}"));
        assert_eq!(message.as_bytes().get(4), Some(&b'/'), "{message:?}");
        assert_eq!(message.as_bytes().get(7), Some(&b'/'), "{message:?}");
        assert!(
            message.contains(&format!(" [{}] ", level.as_str())),
            "{message:?}"
        );
        assert!(
            message.contains(&format!(
                "{}#0: event-{}",
                std::process::id(),
                level.as_str()
            )),
            "{message:?}"
        );
        // В датаграмме ровно один syslog-заголовок: сообщение — это готовая
        // строка error_log, без повторного `<PRI>... tag:`.
        assert!(!message.contains('<'), "{message:?}");
        assert!(!message.contains("Custom_Tag: "), "{message:?}");
    }
    assert_eq!(sink.severity(), 7);
    assert_eq!(sink.priority(), 175);

    // Уровень error_log — отдельный фильтр для каждого контекста/цели.
    let filtered = ErrorLog::single(ErrorLogTarget::Syslog(sink.clone()), LogLevel::Error);
    filtered.write(LogLevel::Warn, "filtered-warn");
    assert_no_syslog(&listener);
    filtered.write(LogLevel::Error, "visible-error");
    let (priority, rest) = split_syslog_header(&recv_syslog(&listener));
    assert_eq!(priority, 21 * 8 + 3);
    assert!(rest.starts_with("Custom_Tag: "), "{rest:?}");
    assert!(rest.contains("visible-error"), "{rest:?}");

    // Без nohostname заголовок содержит имя хоста, снятое при разборе конфига.
    let host_listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let host_port = host_listener.local_addr().unwrap().port();
    let host_sink = Arc::new(SyslogSink::new(
        SyslogServer::parse(&format!("127.0.0.1:{host_port}")).unwrap(),
        23,
        6,
        "nginx".to_string(),
        false,
    ));
    let hostname = host_sink.hostname().expect("hostname").to_string();
    ErrorLog::single(ErrorLogTarget::Syslog(host_sink), LogLevel::Error)
        .write(LogLevel::Error, "host-visible");
    let (priority, rest) = split_syslog_header(&recv_syslog(&host_listener));
    assert_eq!(priority, 23 * 8 + 3);
    let message = rest
        .strip_prefix(&format!("{hostname} nginx: "))
        .unwrap_or_else(|| panic!("hostname header expected: {rest:?}"));
    assert!(message.contains(" [error] "), "{message:?}");
    assert!(message.ends_with("host-visible"), "{message:?}");

    // Несколько целей одного контекста: файл с более подробным порогом и
    // syslog с более строгим; file-логирование не меняется.
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("both.log");
    let file = LogFile::open(&path).unwrap();
    let mut both = ErrorLog::default();
    both.push(ErrorLogTarget::File(file), LogLevel::Notice);
    both.push(ErrorLogTarget::Syslog(sink), LogLevel::Error);
    both.write(LogLevel::Warn, "warn-only-file");
    assert_no_syslog(&listener);
    both.write(LogLevel::Error, "error-both");
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.ends_with('\n'), "{text:?}");
    assert!(text.contains("warn-only-file"), "{text:?}");
    assert!(text.contains("error-both"), "{text:?}");
    let (priority, rest) = split_syslog_header(&recv_syslog(&listener));
    assert_eq!(priority, 21 * 8 + 3);
    assert!(rest.starts_with("Custom_Tag: "), "{rest:?}");
    assert!(rest.contains("error-both"), "{rest:?}");
}

#[test]
fn error_log_layer_sends_filtered_tracing_events_to_syslog() {
    let dir = tempfile::tempdir().unwrap();
    let listener = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let conf = dir.path().join("nginx.conf");
    std::fs::write(
        &conf,
        format!(
            "error_log syslog:server=127.0.0.1:{port},facility=local5,severity=debug,tag=probe,nohostname warn;\n\
             events {{}}\nhttp {{ server {{ listen 127.0.0.1:9; root t; }} }}\n"
        ),
    )
    .unwrap();
    let config = load(&conf).unwrap();
    let subscriber = tracing_subscriber::registry().with(config.error_log_layer());
    tracing::subscriber::with_default(subscriber, || {
        tracing::debug!(target: "compat", "debug-hidden");
        tracing::info!(target: "compat", "info-hidden");
        tracing::info!(target: "access", "access-hidden");
        tracing::warn!(target: "compat", "warn-visible");
        tracing::error!(target: "compat", "error-visible");
    });

    let (priority, rest) = split_syslog_header(&recv_syslog(&listener));
    assert_eq!(priority, 21 * 8 + 4, "warn -> syslog severity 4");
    let message = rest
        .strip_prefix("probe: ")
        .unwrap_or_else(|| panic!("tag/nohostname header expected: {rest:?}"));
    assert!(message.contains(" [warn] "), "{message:?}");
    assert!(message.ends_with("warn-visible"), "{message:?}");
    assert!(!message.contains("info-hidden"), "{message:?}");
    assert!(!message.contains("debug-hidden"), "{message:?}");
    assert!(!message.contains("error-visible"), "{message:?}");

    let (priority, rest) = split_syslog_header(&recv_syslog(&listener));
    assert_eq!(priority, 21 * 8 + 3, "error -> syslog severity 3");
    let message = rest
        .strip_prefix("probe: ")
        .unwrap_or_else(|| panic!("tag/nohostname header expected: {rest:?}"));
    assert!(message.contains(" [error] "), "{message:?}");
    assert!(message.ends_with("error-visible"), "{message:?}");
    assert_no_syslog(&listener);
}

#[cfg(unix)]
#[test]
fn error_log_syslog_unix_datagram_sends_error_line() {
    use std::os::unix::net::UnixDatagram;

    let dir = tempfile::tempdir().unwrap();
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
            "error_log syslog:server=unix:{socket_text},tag=unix_probe,nohostname error;\n\
             events {{}}\nhttp {{ server {{ listen 127.0.0.1:9; root t; }} }}\n"
        ),
    )
    .unwrap();
    let config = load(&conf).unwrap();
    let log = config.error_log.as_ref().unwrap();
    assert_eq!(log.entries().len(), 1);
    log.write(LogLevel::Error, "unix-error");
    let mut buffer = vec![0u8; 8192];
    let size = listener.recv(&mut buffer).expect("unix syslog datagram");
    let datagram = std::str::from_utf8(&buffer[..size]).unwrap();
    let (priority, rest) = split_syslog_header(datagram);
    assert_eq!(priority, 23 * 8 + 3);
    let message = rest
        .strip_prefix("unix_probe: ")
        .unwrap_or_else(|| panic!("tag/nohostname header expected: {rest:?}"));
    assert!(message.contains(" [error] "), "{message:?}");
    assert!(message.ends_with("unix-error"), "{message:?}");
}

#[test]
fn ssi_request_snapshot_debug_redacts_header_values() {
    let snapshot = super::model::SsiRequestSnapshot {
        uri: "/index.html".to_string(),
        args: String::new(),
        request_uri: "/index.html".to_string(),
        method: "GET".to_string(),
        document_root: "/srv/www".to_string(),
        headers: vec![
            ("authorization".to_string(), "Bearer test-token".to_string()),
            ("cookie".to_string(), "session=fake".to_string()),
        ],
    };
    let snapshot_debug = format!("{snapshot:?}");
    assert!(snapshot_debug.contains("authorization"));
    assert!(snapshot_debug.contains("cookie"));
    assert!(!snapshot_debug.contains("Bearer test-token"));
    assert!(!snapshot_debug.contains("session=fake"));

    let mut edit = BodyEdit::default();
    edit.set_ssi_request_snapshot(
        snapshot.uri,
        snapshot.args,
        snapshot.request_uri,
        snapshot.method,
        snapshot.document_root,
        snapshot.headers,
    );
    let edit_debug = format!("{edit:?}");
    assert!(!edit_debug.contains("Bearer test-token"));
    assert!(!edit_debug.contains("session=fake"));
}

#[test]
fn private_temp_dir_reports_creation_failure_and_avoids_fixed_names() {
    let dir = tempfile::tempdir().unwrap();
    let blocker = dir.path().join("not-a-dir");
    std::fs::write(&blocker, b"x").unwrap();
    assert!(
        private_temp_dir_in(&blocker, "proxy").is_err(),
        "temp directory creation failure must be reported"
    );

    let first = private_temp_dir_in(dir.path(), "proxy").unwrap();
    let second = private_temp_dir_in(dir.path(), "proxy").unwrap();
    assert_eq!(first.parent(), Some(dir.path()));
    assert_eq!(second.parent(), Some(dir.path()));
    assert_ne!(first, second, "temp directory name must be unique");
    assert_ne!(
        first,
        dir.path().join("nginr-proxy-temp"),
        "temp directory must not use a fixed shared name"
    );
    let name = first.file_name().unwrap().to_str().unwrap();
    assert!(name.starts_with("nginr-proxy-temp-"));
    assert!(name.len() > "nginr-proxy-temp-".len());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(
            std::fs::symlink_metadata(&first)
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o700
        );
    }
}
