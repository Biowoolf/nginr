use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::{
    build_files, check_location_path, compile_regex, file_args, in_range, normalize_names,
    syslog_facility, syslog_severity, AccessLogDestination, AccessLogSink, AddHeader, BodyEdit,
    BodyJail, ClientBody, Config, ConfigError, ContentTypes, DisableSymlinks, ErrorLog,
    ErrorLogTarget, Expires, Files, GzipStatic, HttpCore, IfModifiedSince, Location, LocationKind,
    LogFile, LogFormat, LogLevel, Reply, ServerTokens, Site, SyslogServer, SyslogSink,
    COMBINED_LOG_FORMAT, MAX_BODY_BYTES, MAX_CONNECTIONS, MAX_HEADER_BYTES, MAX_TIMEOUT_SECS,
    MIN_HEADER_BYTES, MIN_TIMEOUT_SECS,
};
use crate::access::{
    self, Access, AuthSet, BasicAuth, ConnLimit, LimitExcept, RealHeader, RealIp, ReqLimit, Rule,
    Satisfy, Target as AccessTarget, Zones,
};
use crate::extra::{
    DavMethods, Extra, ImageFilter, IndexFormat, Referers, Userid, UseridExpiry, UseridMode,
    XsltParam,
};
use crate::mail::{
    AuthEndpoint, AuthHttpHeader, Door as MailDoor, MailListen, Protocol as MailProtocol,
    Runtime as MailRuntime, Session, StartTls,
};
use crate::otel::{OtelExporter, OtelGlobal, OtelLevel, OtelSpanAttr, TraceContextMode};
use crate::proxy::{
    Balance, CacheTime, CacheZone, Group, HashKey, HeaderVal, HostTarget, MirrorTo, Peer, Proxy,
    RandomTwo, RouteKey, SetHeader, Sticky, Target,
};
use crate::stream::{BindAddr, Pass, Runtime, Seat, Spec, StreamSet, StreamVarsCatalog, Virt};
use crate::vars::{
    self, Cond, Geo, GeoRange, HttpVars, LogEscape, Map, MapPrefixMask, MapRegex, Op, RewriteFlag,
    Split, SplitArm,
};

#[path = "access.rs"]
mod access_directives;
mod apps;
#[path = "extra.rs"]
mod extra_directives;
mod grpc;
mod http_proto;
#[path = "mail.rs"]
mod mail_directives;
#[path = "proxy.rs"]
mod proxy_directives;
#[path = "reply.rs"]
mod reply_directives;
mod scalars;
#[path = "stream.rs"]
mod stream_directives;
mod syntax;
mod tls;
#[path = "vars.rs"]
mod vars_directives;
use access_directives::*;
use apps::*;
use extra_directives::*;
use grpc::*;
use http_proto::*;
use mail_directives::*;
use proxy_directives::*;
use reply_directives::*;
use scalars::{
    one_size, one_string, one_time, one_u32, parse_size, parse_socket, parse_time, parse_u32,
};
use stream_directives::*;
#[cfg(test)]
use syntax::parse_source;
use syntax::{place_of, read_file, Placed, Stmt};
use tls::*;
use vars_directives::*;

pub(super) fn load(path: &Path) -> Result<Config, ConfigError> {
    vars::reset_otel_var_seen();
    let mut stack = HashSet::new();
    let base = path.parent().unwrap_or_else(|| Path::new("."));
    let stmts = read_file(path, base, &mut stack, 0)?;
    let config = build(stmts, base)?;
    if (config.http_vars.otel.present || vars::otel_var_seen()) && trace_env_active() {
        return Err(ConfigError::Invalid(
            "выберите TRACE-001 (env) или nginx OTel; установите SAMPLE_PERCENT=0/уберите OTel"
                .to_string(),
        ));
    }
    Ok(config)
}

/// TRACE-001 включён только валидным `NGINR_TRACE_SAMPLE_PERCENT` в 1..=100.
fn trace_env_active() -> bool {
    std::env::var("NGINR_TRACE_SAMPLE_PERCENT")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .is_some_and(|percent| (1..=100).contains(&percent))
}

struct Limits {
    connections: Option<u32>,
    workers: Option<u32>,
    header_small: Option<u64>,
    header_large: Option<u64>,
    body: Option<u64>,
    header_timeout: Option<Duration>,
    body_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    shutdown_timeout: Option<Duration>,
    /// Принятые compatibility-hint директивы P0-04, по одному разу на имя.
    hints: BTreeSet<&'static str>,
    /// Предупреждения времени загрузки конфига, не привязанные к hint-именам
    /// (например, явный небезопасный `proxy_ssl_verify off`).
    warnings: BTreeSet<String>,
    /// `log_format` (включая встроенный combined); живёт на время разбора.
    log_formats: HashMap<String, Arc<LogFormat>>,
    /// Один append-обработчик на путь для всех access_log/error_log.
    log_files: HashMap<PathBuf, Arc<LogFile>>,
    dns_listen: SocketAddr,
    dns_ttl: u32,
    pid_file: Option<PathBuf>,
}

impl Limits {
    fn set<T: PartialEq>(
        slot: &mut Option<T>,
        value: T,
        placed: &Placed,
        what: &str,
    ) -> Result<(), ConfigError> {
        if let Some(existing) = slot {
            if existing != &value {
                return Err(placed.invalid(format!("{what} задан по-разному")));
            }
        } else {
            *slot = Some(value);
        }
        Ok(())
    }
}

/// Узкий compatibility-профиль P0-04: фиксированный allowlist
/// performance-hint директив, которые принимаются как no-op и не меняют
/// поведение. Всё остальное (`proxy_buffering`, `aio`, `directio`,
/// `http2_push`, `output_buffers`, `gunzip_buffers`, ...) сюда не входит и
/// по-прежнему даёт ошибку загрузки конфига. `proxy_buffer_size`,
/// `proxy_buffers` и `proxy_busy_buffers_size` — настоящие директивы
/// буферизации прокси (PROXY-04), не hints.
///
/// Контексты сверены с исходниками nginx: `sendfile`,
/// `sendfile_max_chunk`, `tcp_nopush`, `tcp_nodelay`, `gzip_buffers`,
/// `types_hash_max_size`, `types_hash_bucket_size` — http, server, location;
/// `server_names_hash_max_size`, `server_names_hash_bucket_size` — только http.
/// Stream-варианты (`tcp_nodelay`, `proxy_buffer_size`, `*_hash_*` в
/// stream/server) в этот HTTP-профиль не входят.
#[derive(Clone, Copy)]
struct CompatHint {
    name: &'static str,
    /// Разрешена ли директива в server (в http разрешены все из списка).
    server: bool,
    /// Разрешена ли директива в location.
    location: bool,
}

/// Единственный allowlist P0-04. Расширять только осознанно и вместе с
/// тестом `compat_hint_registry_is_exact_allowlist`.
const COMPAT_HINTS: &[CompatHint] = &[
    CompatHint {
        name: "tcp_nopush",
        server: true,
        location: true,
    },
    CompatHint {
        name: "tcp_nodelay",
        server: true,
        location: true,
    },
    CompatHint {
        name: "gzip_buffers",
        server: true,
        location: true,
    },
    CompatHint {
        name: "types_hash_max_size",
        server: true,
        location: true,
    },
    CompatHint {
        name: "types_hash_bucket_size",
        server: true,
        location: true,
    },
    CompatHint {
        name: "server_names_hash_max_size",
        server: false,
        location: false,
    },
    CompatHint {
        name: "server_names_hash_bucket_size",
        server: false,
        location: false,
    },
];

#[derive(Clone, Copy)]
enum HintScope {
    Http,
    Server,
    Location,
}

fn compat_hint(name: &str, scope: HintScope) -> Option<&'static CompatHint> {
    COMPAT_HINTS.iter().find(|hint| {
        hint.name == name
            && match scope {
                HintScope::Http => true,
                HintScope::Server => hint.server,
                HintScope::Location => hint.location,
            }
    })
}

fn is_compat_hint_name(name: &str) -> bool {
    COMPAT_HINTS.iter().any(|hint| hint.name == name)
}

/// Текст предупреждения, которое main печатает с target `compat`: директива
/// распознана ради stock-конфигов, но ничего не настраивает.
fn compat_hint_warning(name: &str) -> String {
    format!("директива {name} принята как compatibility hint и не меняет поведение (no-op)")
}

/// Проверить синтаксис значения no-op директивы и запомнить имя для warning.
/// Неверное значение/число аргументов/контекст — обычная ошибка конфига.
fn apply_compat_hint(
    name: &str,
    args: &[String],
    placed: &Placed,
    scope: HintScope,
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    let Some(hint) = compat_hint(name, scope) else {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    };
    match hint.name {
        "tcp_nopush" | "tcp_nodelay" => {
            if args.len() != 1 {
                return Err(placed.invalid(format!("{}: on или off", hint.name)));
            }
            on_off(args, placed, hint.name)?;
        }
        "gzip_buffers" => {
            let [number, size] = args else {
                return Err(placed.invalid(format!("{}: число и размер", hint.name)));
            };
            match parse_u32(number) {
                Ok(0) | Err(()) => {
                    return Err(
                        placed.invalid(format!("{}: неверное число буферов ({number})", hint.name))
                    );
                }
                Ok(_) => {}
            }
            if parse_size(size).is_err() {
                return Err(placed.invalid(format!("{}: не размер буфера ({size})", hint.name)));
            }
        }
        "types_hash_max_size"
        | "types_hash_bucket_size"
        | "server_names_hash_max_size"
        | "server_names_hash_bucket_size" => {
            let [value] = args else {
                return Err(placed.invalid(format!("{}: одно число", hint.name)));
            };
            if parse_u32(value).is_err() {
                return Err(placed.invalid(format!("{}: не число ({value})", hint.name)));
            }
        }
        other => return Err(placed.invalid(format!("неизвестная директива {other}"))),
    }
    limits.hints.insert(hint.name);
    Ok(())
}

struct Inherit {
    root: Option<String>,
    index: Option<Vec<String>>,
    error_page: Option<BTreeMap<String, String>>,
    proxy: ProxyDraft,
    grpc: GrpcDraft,
    apps: AppsDraft,
    reply: ReplyDraft,
    body: BodyDraft,
    access: AccessDraft,
    http2: Http2Draft,
    http3: Http3Draft,
    extra: ExtraDraft,
    ssl: SslDraft,
}

/// Серверные TLS-директивы в http/server. Локальные значения перекрывают
/// унаследованные из http по каждой директиве отдельно.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct SslDraft {
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    protocols: Option<(bool, bool)>,
    verify_client: Option<crate::tls::ClientVerify>,
    client_ca: Option<PathBuf>,
    trusted_ca: Option<PathBuf>,
    crl: Option<PathBuf>,
    ciphers: Option<crate::tls::CipherPolicy>,
    prefer_server_ciphers: Option<bool>,
    curves: Option<crate::tls::CurveChoice>,
    sessions: crate::tls::SessionSettings,
    /// Ответ OCSP, прочитанный из `ssl_stapling_file` один раз при разборе.
    stapling: Option<Vec<u8>>,
    /// `ssl_stapling on|off`. `None` — директива на этом уровне не задана.
    stapling_enabled: Option<bool>,
    /// `ssl_stapling_verify on|off`. `None` — директива на этом уровне не задана.
    stapling_verify: Option<bool>,
    /// `ssl_stapling_responder` URL. `None` — директива на этом уровне не задана.
    stapling_responder: Option<String>,
    /// `ssl_ocsp off|on|leaf`. `None` — директива на этом уровне не задана.
    ocsp: Option<crate::tls::ClientOcsp>,
    /// `ssl_ocsp_responder` URL. `None` — директива на этом уровне не задана.
    ocsp_responder: Option<String>,
    /// `ssl_ocsp_cache off|shared:name:size`. `None` — директива на этом уровне не задана.
    ocsp_cache: Option<crate::tls::OcspCache>,
}

impl SslDraft {
    /// Перекрыть `parent` (http) значениями `self` (server) по директивам.
    fn over(&self, parent: &SslDraft) -> SslDraft {
        SslDraft {
            certificate: self
                .certificate
                .clone()
                .or_else(|| parent.certificate.clone()),
            key: self.key.clone().or_else(|| parent.key.clone()),
            protocols: self.protocols.or(parent.protocols),
            verify_client: self.verify_client.or(parent.verify_client),
            client_ca: self.client_ca.clone().or_else(|| parent.client_ca.clone()),
            trusted_ca: self
                .trusted_ca
                .clone()
                .or_else(|| parent.trusted_ca.clone()),
            crl: self.crl.clone().or_else(|| parent.crl.clone()),
            ciphers: self.ciphers.clone().or_else(|| parent.ciphers.clone()),
            prefer_server_ciphers: self.prefer_server_ciphers.or(parent.prefer_server_ciphers),
            curves: self.curves.clone().or_else(|| parent.curves.clone()),
            sessions: crate::tls::SessionSettings {
                cache: self
                    .sessions
                    .cache
                    .clone()
                    .or_else(|| parent.sessions.cache.clone()),
                timeout: self.sessions.timeout.or(parent.sessions.timeout),
                tickets: self.sessions.tickets.or(parent.sessions.tickets),
            },
            stapling: self.stapling.clone().or_else(|| parent.stapling.clone()),
            stapling_enabled: self.stapling_enabled.or(parent.stapling_enabled),
            stapling_verify: self.stapling_verify.or(parent.stapling_verify),
            stapling_responder: self
                .stapling_responder
                .clone()
                .or_else(|| parent.stapling_responder.clone()),
            ocsp: self.ocsp.or(parent.ocsp),
            ocsp_responder: self
                .ocsp_responder
                .clone()
                .or_else(|| parent.ocsp_responder.clone()),
            ocsp_cache: self
                .ocsp_cache
                .clone()
                .or_else(|| parent.ocsp_cache.clone()),
        }
    }
}

fn build(stmts: Vec<Stmt>, base: &Path) -> Result<Config, ConfigError> {
    let mut limits = Limits {
        connections: None,
        workers: None,
        header_small: None,
        header_large: None,
        body: None,
        header_timeout: None,
        body_timeout: None,
        write_timeout: None,
        shutdown_timeout: None,
        hints: BTreeSet::new(),
        warnings: BTreeSet::new(),
        log_formats: fresh_log_formats(),
        log_files: HashMap::new(),
        dns_listen: SocketAddr::from(([0, 0, 0, 0], 53)),
        dns_ttl: 1,
        pid_file: None,
    };
    let mut http = None;
    let mut stream_body = None;
    let mut mail_body = None;
    let mut main_error_log: Option<ErrorLog> = None;
    let mut main_error_log_own = false;
    for stmt in stmts {
        let placed = place_of(&stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "worker_shutdown_timeout" => {
                let value = one_time(&args, &placed)?;
                Limits::set(&mut limits.shutdown_timeout, value, &placed, &name)?;
            }
            Stmt::Dir { name, args, .. } if name == "worker_processes" => {
                let value = parse_worker_processes(&args, &placed)?;
                Limits::set(&mut limits.workers, value, &placed, &name)?;
            }
            Stmt::Dir { name, args, .. } if name == "pid" => {
                if limits.pid_file.is_some() {
                    return Err(placed.invalid("pid повторяется"));
                }
                let text = one_string(&args, &placed)?;
                limits.pid_file = Some(config_file(base, &text, &placed, "pid")?);
            }
            Stmt::Dir { name, args, .. } if name == "error_log" => {
                apply_error_log(
                    &args,
                    &placed,
                    &mut limits,
                    &mut main_error_log,
                    &mut main_error_log_own,
                )?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "events" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у events нет аргументов"));
                }
                parse_events(&body, &mut limits)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "http" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у http нет аргументов"));
                }
                if http.is_some() {
                    return Err(placed.invalid("блок http повторяется"));
                }
                http = Some(body);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "stream" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у stream нет аргументов"));
                }
                if stream_body.is_some() {
                    return Err(placed.invalid("блок stream повторяется"));
                }
                stream_body = Some(body);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "mail" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у mail нет аргументов"));
                }
                if mail_body.is_some() {
                    return Err(placed.invalid("блок mail повторяется"));
                }
                mail_body = Some(body);
            }
            other => return Err(reject(&other)),
        }
    }
    if http.is_none() && stream_body.is_none() && mail_body.is_none() {
        return Err(ConfigError::Invalid("нет блока http".into()));
    }
    let stream = if let Some(body) = &stream_body {
        parse_stream(body, base, &mut limits)?
    } else {
        Runtime::default()
    };
    let mail = if let Some(body) = &mail_body {
        parse_mail(body, base, &mut limits)?
    } else {
        MailRuntime::default()
    };
    let serve_http = http.is_some();
    let (
        listen,
        sites,
        tls,
        http2,
        http3,
        proxy_protocol,
        listen_backlog,
        listen_ipv6only,
        listen_reuseport,
        listen_rcvbuf,
        listen_sndbuf,
        listen_so_keepalive,
        others,
        jobs,
        zones,
        http_vars,
        error_log,
    ) = if let Some(body) = http {
        let (endpoints, jobs, zones, http_vars, http_error_log) =
            parse_http(&body, &mut limits, base, main_error_log)?;
        let mut endpoints = endpoints.into_iter();
        let first = endpoints
            .next()
            .ok_or_else(|| ConfigError::Invalid("нет listen".into()))?;
        (
            first.listen,
            first.sites,
            first.tls,
            first.http2,
            first.http3,
            first.proxy_protocol,
            first.backlog,
            first.ipv6only,
            first.reuseport,
            first.rcvbuf,
            first.sndbuf,
            first.so_keepalive,
            endpoints.collect::<Vec<_>>(),
            jobs,
            zones,
            http_vars,
            http_error_log,
        )
    } else {
        (
            SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
            Vec::new(),
            None,
            super::Http2::default(),
            super::Http3::default(),
            false,
            None,
            None,
            false,
            None,
            None,
            None,
            Vec::new(),
            Vec::new(),
            Arc::new(Zones::default()),
            Arc::new(crate::vars::HttpVars::default()),
            main_error_log,
        )
    };
    let header = match (limits.header_small, limits.header_large) {
        (Some(small), Some(large)) if large < small => {
            return Err(ConfigError::Invalid(
                "large_client_header_buffers меньше client_header_buffer_size".into(),
            ));
        }
        (_, Some(large)) => large,
        (Some(small), None) => small,
        (None, None) => 8 * 1024,
    };
    let header_timeout = limits
        .header_timeout
        .unwrap_or_else(|| Duration::from_secs(60));
    let body_timeout = limits
        .body_timeout
        .unwrap_or_else(|| Duration::from_secs(60));
    let mut warnings: Vec<String> = limits
        .hints
        .iter()
        .map(|name| compat_hint_warning(name))
        .collect();
    warnings.extend(limits.warnings.iter().cloned());
    let configured_body = limits.body.unwrap_or(1024 * 1024);
    let (max_body_bytes, max_response_body_bytes) = if configured_body == 0 {
        // `client_max_body_size 0` отключает только лимит входного тела.
        // Фильтры ответа (gunzip/sub_filter/XSLT/image_filter) остаются
        // ограничены безопасным значением по умолчанию.
        (u64::MAX, 1024 * 1024)
    } else {
        let limit = in_range("client_max_body_size", configured_body, 1, MAX_BODY_BYTES)?;
        (limit, limit)
    };
    Ok(Config {
        listen,
        max_connections: in_range(
            "worker_connections",
            limits.connections.unwrap_or(512),
            1,
            MAX_CONNECTIONS,
        )?,
        worker_processes: limits.workers.unwrap_or(1),
        max_header_bytes: in_range("заголовок", header, MIN_HEADER_BYTES, MAX_HEADER_BYTES)?,
        // nginx: `client_max_body_size 0` отключает проверку размера тела.
        // Внутри используем u64::MAX, чтобы все сравнения `len > max_body`
        // для запроса оставались корректными без особого случая.
        max_body_bytes,
        max_response_body_bytes,
        header_timeout: check_duration("client_header_timeout", header_timeout)?,
        body_timeout: check_duration("client_body_timeout", body_timeout)?,
        write_timeout: check_duration(
            "send_timeout",
            limits
                .write_timeout
                .unwrap_or_else(|| Duration::from_secs(60)),
        )?,
        shutdown_timeout: check_duration(
            "worker_shutdown_timeout",
            limits
                .shutdown_timeout
                .unwrap_or_else(|| Duration::from_secs(60)),
        )?,
        sites,
        tls,
        others,
        challenges: {
            let board = crate::acme::ChallengeBoard::new();
            if jobs
                .iter()
                .any(|job| job.challenge == crate::acme::ChallengeKind::Dns01)
            {
                board.set_dns(limits.dns_listen, limits.dns_ttl);
            }
            board
        },
        acme: jobs,
        zones,
        http_vars,
        http2,
        http3,
        proxy_protocol,
        listen_backlog,
        listen_ipv6only,
        listen_reuseport,
        listen_rcvbuf,
        listen_sndbuf,
        listen_so_keepalive,
        pid_file: limits.pid_file.clone(),
        serve_http,
        stream,
        mail,
        warnings,
        error_log,
    })
}

const MAX_WORKER_PROCESSES: u32 = 1024;

fn parse_worker_processes(args: &[String], placed: &Placed) -> Result<u32, ConfigError> {
    let text = one_string(args, placed)?;
    if text == "auto" {
        let n = std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1);
        return Ok((n as u32).clamp(1, MAX_WORKER_PROCESSES));
    }
    let value = parse_u32(&text)
        .map_err(|_| placed.invalid(format!("worker_processes: не число ({text})")))?;
    in_range("worker_processes", value, 1, MAX_WORKER_PROCESSES).map_err(|err| placed.wrap(err))
}

fn parse_events(body: &[Stmt], limits: &mut Limits) -> Result<(), ConfigError> {
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "worker_connections" => {
                let value = one_u32(args, &placed)?;
                Limits::set(&mut limits.connections, value, &placed, name)?;
            }
            other => return Err(reject(other)),
        }
    }
    Ok(())
}

fn fresh_log_formats() -> HashMap<String, Arc<LogFormat>> {
    let template = vars::parse_template(COMBINED_LOG_FORMAT, false, &HashSet::new())
        .expect("встроенный combined должен разбираться");
    let mut formats = HashMap::new();
    formats.insert(
        "combined".to_string(),
        Arc::new(LogFormat {
            name: "combined".to_string(),
            template,
            escape: LogEscape::Default,
        }),
    );
    formats
}

fn parse_log_format(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    stream: bool,
) -> Result<Arc<LogFormat>, ConfigError> {
    let Some(name) = args.first() else {
        return Err(placed.invalid("log_format: имя формата"));
    };
    if name.is_empty() || name.contains('$') || name.contains('=') || name.contains('"') {
        return Err(placed.invalid(format!("log_format: имя {name:?}")));
    }
    let mut rest = &args[1..];
    let mut escape = LogEscape::Default;
    if let Some(first) = rest.first() {
        if let Some(value) = first.strip_prefix("escape=") {
            escape = match value {
                "default" => LogEscape::Default,
                "json" => LogEscape::Json,
                "none" => LogEscape::None,
                _ => return Err(placed.invalid("log_format: escape=default|json|none")),
            };
            rest = &rest[1..];
        }
    }
    if rest.is_empty() {
        return Err(placed.invalid("log_format: пустая строка формата"));
    }
    let joined = rest.concat();
    let template = if stream {
        vars::parse_stream_template(&joined, false, known)
    } else {
        vars::parse_template(&joined, false, known)
    }
    .map_err(|err| placed.invalid(format!("log_format {name}: {err}")))?;
    Ok(Arc::new(LogFormat {
        name: name.clone(),
        template,
        escape,
    }))
}

fn log_file_handle(
    limits: &mut Limits,
    path: &Path,
    placed: &Placed,
    directive: &str,
) -> Result<Arc<LogFile>, ConfigError> {
    if path.as_os_str().is_empty() || path.to_string_lossy().contains('\0') {
        return Err(placed.invalid(format!("{directive}: пустой путь")));
    }
    if let Some(file) = limits.log_files.get(path) {
        return Ok(Arc::clone(file));
    }
    let file = LogFile::open(path).map_err(|err| {
        placed.invalid(format!(
            "{directive}: не открыт файл {}: {err}",
            path.display()
        ))
    })?;
    limits
        .log_files
        .insert(path.to_path_buf(), Arc::clone(&file));
    Ok(file)
}

/// `access_log path [format [buffer=size] [gzip[=level]] [flush=time]
/// [if=condition]] | off;`. Параметры после формата можно задавать в любом
/// порядке; как и в nginx, повторы перекрывают предыдущее значение.
fn apply_access_log(
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
    limits: &mut Limits,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    // Форматы HTTP живут в общем `limits.log_formats` (включая встроенный
    // combined). Копия карты нужна, чтобы дальше заимствовать `limits`
    // изменяемо для общего обработчика файлов.
    let formats = limits.log_formats.clone();
    apply_access_log_with(
        args,
        placed,
        &mut draft.access_logs,
        &mut draft.access_log_own,
        limits,
        &formats,
        known,
        Some("combined"),
        false,
    )
}

fn apply_stream_access_log(
    args: &[String],
    placed: &Placed,
    draft: &mut StreamDraft,
    limits: &mut Limits,
    formats: &HashMap<String, Arc<LogFormat>>,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    apply_access_log_with(
        args,
        placed,
        &mut draft.access_logs,
        &mut draft.access_log_own,
        limits,
        formats,
        known,
        // В nginx stream нет встроенного формата combined: второй аргумент
        // (имя формата) обязателен, иначе "log format is not specified".
        None,
        true,
    )
}

/// Общий разбор `access_log` для HTTP и stream: `off`, syslog, файл,
/// buffer/gzip/flush, `if=`. Отличия только в таблице форматов, наборе
/// известных переменных и обязательности имени формата.
#[allow(clippy::too_many_arguments)]
fn apply_access_log_with(
    args: &[String],
    placed: &Placed,
    logs: &mut Option<Vec<Arc<AccessLogSink>>>,
    own: &mut bool,
    limits: &mut Limits,
    formats: &HashMap<String, Arc<LogFormat>>,
    known: &HashSet<String>,
    default_format: Option<&'static str>,
    stream: bool,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("access_log: путь или off"));
    }
    if args[0] == "off" {
        if args.len() != 1 {
            return Err(placed.invalid("access_log: off не сочетается с параметрами"));
        }
        if *own && logs.as_ref().is_some_and(|sinks| !sinks.is_empty()) {
            return Err(placed.invalid("access_log off вместе с другими access_log"));
        }
        *logs = Some(Vec::new());
        *own = true;
        return Ok(());
    }
    let syslog = if args[0].starts_with("syslog:") {
        Some(parse_syslog_sink(&args[0], placed, "access_log")?)
    } else {
        None
    };
    let path = if syslog.is_some() {
        None
    } else {
        if args[0].contains('$') {
            return Err(
                placed.invalid("access_log: переменные в пути есть в nginx, у нас пока нет")
            );
        }
        Some(Path::new(&args[0]))
    };
    let mut format_name = default_format;
    let mut index = 1;
    // nginx всегда считает второй аргумент именем формата: параметры без
    // формата (`access_log path buffer=...`) — это неизвестный формат.
    if let Some(candidate) = args.get(index) {
        format_name = Some(candidate.as_str());
        index += 1;
    }
    let Some(format_name) = format_name else {
        return Err(placed.invalid("access_log: не задан формат (log format is not specified)"));
    };
    let Some(format) = formats.get(format_name).cloned() else {
        return Err(placed.invalid(format!("access_log: неизвестный формат {format_name}")));
    };
    let mut buffer_size: Option<u64> = None;
    let mut flush: Option<Duration> = None;
    let mut gzip: Option<u32> = None;
    let mut condition = None;
    for arg in &args[index..] {
        if let Some(value) = arg.strip_prefix("buffer=") {
            let size = parse_access_log_buffer(value)
                .map_err(|()| placed.invalid(format!("access_log: неверный buffer={value}")))?;
            buffer_size = Some(size);
            continue;
        }
        if let Some(value) = arg.strip_prefix("flush=") {
            let time = parse_access_log_flush(value)
                .map_err(|()| placed.invalid(format!("access_log: неверный flush={value}")))?;
            flush = Some(time);
            continue;
        }
        if arg == "gzip" {
            gzip = Some(1);
            continue;
        }
        if let Some(value) = arg.strip_prefix("gzip=") {
            let level: u32 = if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) {
                value
                    .parse()
                    .map_err(|_| placed.invalid(format!("access_log: неверный gzip={value}")))?
            } else {
                return Err(placed.invalid(format!("access_log: неверный gzip={value}")));
            };
            if !(1..=9).contains(&level) {
                return Err(placed.invalid(format!("access_log: неверный gzip={value}")));
            }
            gzip = Some(level);
            continue;
        }
        if let Some(value) = arg.strip_prefix("if=") {
            let parsed = if stream {
                vars::parse_stream_template(value, false, known)
            } else {
                vars::parse_template(value, false, known)
            };
            condition =
                Some(parsed.map_err(|err| placed.invalid(format!("access_log if: {err}")))?);
            continue;
        }
        return Err(placed.invalid(format!("access_log: неизвестный параметр {arg}")));
    }
    // nginx: `gzip` без buffer включает буфер по умолчанию 64k, а `flush`
    // без buffer (в том числе без неявного gzip-буфера) — ошибка конфига.
    if gzip.is_some() && buffer_size.is_none() {
        buffer_size = Some(64 * 1024);
    }
    if flush.is_some() && buffer_size.is_none() {
        return Err(placed.invalid(format!("access_log: для {} не задан buffer", args[0])));
    }
    // nginx: с syslog нельзя buffer/gzip/flush. `flush=` без buffer уже
    // отклонён выше (как "no buffer is defined"), `buffer=`/`gzip` — здесь.
    if let Some(syslog) = syslog {
        if buffer_size.is_some() {
            return Err(placed.invalid("access_log: logs to syslog cannot be buffered"));
        }
        push_access_log_sink(
            logs,
            own,
            AccessLogSink {
                format,
                destination: AccessLogDestination::Syslog(syslog),
                condition,
            },
        );
        return Ok(());
    }
    let Some(path) = path else {
        return Err(placed.invalid("access_log: путь или syslog"));
    };
    let file = log_file_handle(limits, path, placed, "access_log")?;
    if let Some(size) = buffer_size {
        let capacity = usize::try_from(size)
            .map_err(|_| placed.invalid(format!("access_log: слишком большой buffer={size}")))?;
        file.configure_access_buffer(capacity, flush, gzip)
            .map_err(|()| {
                placed.invalid(format!(
                    "access_log: файл {} уже определён с другими параметрами buffer/flush/gzip",
                    path.display()
                ))
            })?;
    }
    push_access_log_sink(
        logs,
        own,
        AccessLogSink {
            format,
            destination: AccessLogDestination::File {
                path: path.to_path_buf(),
                file,
            },
            condition,
        },
    );
    Ok(())
}

/// Добавить приёмник в текущий контекст. Первый собственный `access_log`
/// отменяет наследование; несколько директив на одном уровне копятся.
fn push_access_log_sink(
    logs: &mut Option<Vec<Arc<AccessLogSink>>>,
    own: &mut bool,
    sink: AccessLogSink,
) {
    if !*own {
        *logs = Some(Vec::new());
        *own = true;
    }
    logs.get_or_insert_with(Vec::new).push(Arc::new(sink));
}

/// `syslog:server=address[,facility=...][,severity=...][,tag=...][,nohostname]`
/// по `ngx_syslog_parse_args`. Параметры — через запятую в любом порядке;
/// `server` обязателен; `server`/`facility`/`severity`/`tag` не повторяются;
/// `nohostname` можно повторять. Никаких `nofail`/`escape`/TCP у nginx нет —
/// это неизвестные параметры.
fn parse_syslog_sink(
    spec: &str,
    placed: &Placed,
    directive: &str,
) -> Result<Arc<SyslogSink>, ConfigError> {
    let invalid = |message: String| placed.invalid(format!("{directive}: {message}"));
    let body = &spec["syslog:".len()..];
    let mut server: Option<SyslogServer> = None;
    let mut facility: Option<u8> = None;
    let mut severity: Option<u8> = None;
    let mut tag: Option<String> = None;
    let mut nohostname = false;
    for item in body.split(',') {
        if let Some(value) = item.strip_prefix("server=") {
            if server.is_some() {
                return Err(invalid("duplicate syslog \"server\"".to_string()));
            }
            let parsed = SyslogServer::parse(value)
                .map_err(|err| invalid(format!("{err} in syslog server \"{value}\"")))?;
            server = Some(parsed);
        } else if let Some(value) = item.strip_prefix("facility=") {
            if facility.is_some() {
                return Err(invalid("duplicate syslog \"facility\"".to_string()));
            }
            let Some(code) = syslog_facility(value) else {
                return Err(invalid(format!("unknown syslog facility \"{value}\"")));
            };
            facility = Some(code);
        } else if let Some(value) = item.strip_prefix("severity=") {
            if severity.is_some() {
                return Err(invalid("duplicate syslog \"severity\"".to_string()));
            }
            let Some(code) = syslog_severity(value) else {
                return Err(invalid(format!("unknown syslog severity \"{value}\"")));
            };
            severity = Some(code);
        } else if let Some(value) = item.strip_prefix("tag=") {
            if tag.is_some() {
                return Err(invalid("duplicate syslog \"tag\"".to_string()));
            }
            // RFC 3164: TAG — до 32 символов; nginx (после tolower) разрешает
            // только ASCII-цифры, буквы и подчёркивание.
            if value.len() > 32 {
                return Err(invalid("syslog tag length exceeds 32".to_string()));
            }
            if !value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(invalid(
                    "syslog \"tag\" only allows alphanumeric characters and underscore".to_string(),
                ));
            }
            tag = Some(value.to_string());
        } else if item == "nohostname" {
            nohostname = true;
        } else {
            return Err(invalid(format!("unknown syslog parameter \"{item}\"")));
        }
    }
    let Some(server) = server else {
        return Err(invalid("no syslog server specified".to_string()));
    };
    Ok(Arc::new(SyslogSink::new(
        server,
        facility.unwrap_or(23), // local7
        severity.unwrap_or(6),  // info
        tag.unwrap_or_else(|| "nginx".to_string()),
        nohostname,
    )))
}

/// `buffer=size` по правилам `ngx_parse_size`: целое без знака и
/// необязательный суффикс k/K или m/M. Ноль и отрицательное — ошибка.
fn parse_access_log_buffer(text: &str) -> Result<u64, ()> {
    let (digits, scale) = if let Some(digits) = text.strip_suffix(['k', 'K']) {
        (digits, 1024u64)
    } else if let Some(digits) = text.strip_suffix(['m', 'M']) {
        (digits, 1024 * 1024)
    } else {
        (text, 1)
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let number: u64 = digits.parse().map_err(|_| ())?;
    let size = number.checked_mul(scale).ok_or(())?;
    if size == 0 || usize::try_from(size).is_err() {
        return Err(());
    }
    Ok(size)
}

/// `flush=time` как `ngx_parse_time(..., 0)`: результат в миллисекундах,
/// поддерживаются составные значения (`1h30m`), единицы w/d/h/m/s/ms.
/// Месяцы и годы в миллисекундном формате nginx не принимает.
fn parse_access_log_flush(text: &str) -> Result<Duration, ()> {
    let bytes = text.as_bytes();
    let mut index = 0;
    let mut value: u64 = 0;
    let mut has_digits = false;
    let mut last_rank = 0u8;
    let mut total_ms: u64 = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            has_digits = true;
            value = value
                .checked_mul(10)
                .and_then(|current| current.checked_add(u64::from(byte - b'0')))
                .ok_or(())?;
            if value > i64::MAX as u64 {
                return Err(());
            }
            index += 1;
            continue;
        }
        let (rank, unit_ms, width) = match byte {
            b'w' => (1u8, 7 * 24 * 60 * 60 * 1000u64, 1usize),
            b'd' => (2, 24 * 60 * 60 * 1000, 1),
            b'h' => (3, 60 * 60 * 1000, 1),
            b'm' if bytes.get(index + 1) == Some(&b's') => (6, 1, 2),
            b'm' => (4, 60 * 1000, 1),
            b's' => (5, 1000, 1),
            b' ' => {
                index += 1;
                continue;
            }
            _ => return Err(()),
        };
        if !has_digits || rank <= last_rank {
            return Err(());
        }
        let component = value.checked_mul(unit_ms).ok_or(())?;
        total_ms = total_ms.checked_add(component).ok_or(())?;
        value = 0;
        has_digits = false;
        last_rank = rank;
        index += width;
    }
    if has_digits {
        // Хвостовое число без единицы nginx трактует как секунды.
        let component = value.checked_mul(1000).ok_or(())?;
        total_ms = total_ms.checked_add(component).ok_or(())?;
    }
    if total_ms == 0 {
        return Err(());
    }
    Ok(Duration::from_millis(total_ms))
}

/// `error_log path|stderr|off|syslog:... [level];`. Уровень по умолчанию —
/// error. Несколько директив на одном уровне копятся (как в nginx 1.5.2+),
/// первая собственная директива контекста отменяет наследование.
fn apply_error_log(
    args: &[String],
    placed: &Placed,
    limits: &mut Limits,
    slot: &mut Option<ErrorLog>,
    own: &mut bool,
) -> Result<(), ConfigError> {
    let Some(target) = args.first() else {
        return Err(placed.invalid("error_log: путь, stderr или off"));
    };
    if args.len() > 2 {
        return Err(placed.invalid("error_log: цель и необязательный уровень"));
    }
    let level = match args.get(1) {
        Some(text) => LogLevel::parse(text)
            .ok_or_else(|| placed.invalid(format!("error_log: неизвестный уровень {text}")))?,
        None => LogLevel::Error,
    };
    if target == "off" {
        // Сохранённая совместимость: `off` выключает контекст и перекрывает
        // ранее заданные на этом же уровне цели (как раньше одна цель).
        *slot = Some(ErrorLog::off());
        *own = true;
        return Ok(());
    }
    let target = match target.as_str() {
        "stderr" => ErrorLogTarget::Stderr,
        path if path.starts_with("syslog:") => {
            ErrorLogTarget::Syslog(parse_syslog_sink(path, placed, "error_log")?)
        }
        path => {
            let file = log_file_handle(limits, Path::new(path), placed, "error_log")?;
            ErrorLogTarget::File(file)
        }
    };
    if *own {
        let log = slot.get_or_insert_with(ErrorLog::default);
        // `off`, за которым снова следует активная цель: последняя директива
        // снимает выключение (прежняя семантика single-target last wins).
        if log.only_off() {
            log.clear();
        }
        log.push(target, level);
    } else {
        *slot = Some(ErrorLog::single(target, level));
        *own = true;
    }
    Ok(())
}

type HttpBuilt = (
    Vec<super::Endpoint>,
    Vec<crate::acme::Job>,
    Arc<Zones>,
    Arc<HttpVars>,
    Option<ErrorLog>,
);

fn parse_http(
    body: &[Stmt],
    limits: &mut Limits,
    base: &Path,
    main_error_log: Option<ErrorLog>,
) -> Result<HttpBuilt, ConfigError> {
    let mut inherit = Inherit {
        root: None,
        index: None,
        error_page: None,
        proxy: fresh_draft(),
        grpc: fresh_grpc(),
        apps: fresh_apps(),
        reply: fresh_reply(),
        body: fresh_body(),
        access: fresh_access(),
        http2: fresh_http2(),
        http3: fresh_http3(),
        extra: fresh_extra(),
        ssl: SslDraft::default(),
    };
    let mut zones = Zones::default();
    let mut servers = Vec::new();
    let mut upstreams = BTreeMap::new();
    let mut upstream_zones = Vec::new();
    let mut issuers = BTreeMap::new();
    let mut known = HashSet::new();
    collect_var_names(body, &mut known);
    let mut set_vars = HashSet::new();
    collect_set_var_names(body, &mut set_vars);
    let mut auth_set_vars = HashSet::new();
    collect_auth_set_var_names(body, &mut auth_set_vars);
    let mut log_known = known.clone();
    for name in &set_vars {
        // Если имя также объявлено auth_request_set, его итоговое значение
        // сохраняется в снимке access_log и потому известно лог-фазе.
        if !auth_set_vars.contains(name) {
            log_known.remove(name);
        }
    }
    inherit.reply.error_log = main_error_log.clone();
    // log_format может стоять после access_log, который на него ссылается:
    // собираем форматы заранее (как и nginx, формат живёт в http целиком).
    for stmt in body {
        if let Stmt::Dir { name, args, .. } = stmt {
            if name == "log_format" {
                let placed = place_of(stmt);
                let format = parse_log_format(args, &placed, &log_known, false)?;
                if limits.log_formats.contains_key(&format.name) {
                    return Err(placed.invalid(format!("log_format {} повторяется", format.name)));
                }
                limits.log_formats.insert(format.name.clone(), format);
            }
        }
    }
    let mut owners: HashMap<String, &'static str> = HashMap::new();
    let mut http_vars = HttpVars::default();
    let mut rewrite_log = false;
    let mut caches = BTreeMap::new();
    let mut cache_path_claims = BTreeMap::new();
    let mut dns_listen = limits.dns_listen;
    let mut dns_ttl = limits.dns_ttl;
    let mut dns_port_set = false;
    let mut dns_ttl_set = false;
    for stmt in body {
        if let Stmt::Block { name, .. } = stmt {
            if name == "server" || name == "upstream" || name == "acme_issuer" {
                continue;
            }
        }
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, .. } if name == "log_format" => {}
            Stmt::Dir { name, args, .. } if name == "error_log" => {
                apply_error_log(
                    args,
                    &placed,
                    limits,
                    &mut inherit.reply.error_log,
                    &mut inherit.reply.error_log_own,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_access_log(args, &placed, &mut inherit.reply, limits, &log_known)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_max_body_size" => {
                let value = one_size(args, &placed)?;
                Limits::set(&mut limits.body, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "large_client_header_buffers" => {
                if args.len() != 2 {
                    return Err(placed.invalid("large_client_header_buffers: число и размер"));
                }
                let _count = parse_u32(&args[0])
                    .map_err(|_| placed.invalid("large_client_header_buffers: число буферов"))?;
                if _count == 0 {
                    return Err(placed.invalid("large_client_header_buffers: число буферов 0"));
                }
                let size = parse_size(&args[1])
                    .map_err(|_| placed.invalid("large_client_header_buffers: размер"))?;
                Limits::set(&mut limits.header_large, size, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_header_buffer_size" => {
                let value = one_size(args, &placed)?;
                Limits::set(&mut limits.header_small, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_header_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.header_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_body_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.body_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "send_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.write_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "root" => {
                let value = one_string(args, &placed)?;
                reject_var_path(&value, &placed, name)?;
                Limits::set(&mut inherit.root, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "index" => {
                let value = index_args(args, &placed)?;
                Limits::set(&mut inherit.index, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "error_page" => {
                merge_error_page(&mut inherit.error_page, args, &placed)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "types" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у types нет аргументов"));
                }
                apply_types_block(body, &mut inherit.reply)?;
            }
            Stmt::Dir { name, args, .. } if name == "default_type" => {
                apply_default_type(args, &placed, &mut inherit.reply)?;
            }
            Stmt::Dir { name, args, .. } if is_compat_hint_name(name) => {
                apply_compat_hint(name, args, &placed, HintScope::Http, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_ssl_directive(name) => {
                apply_ssl(name, args, &placed, base, &mut inherit.ssl)?;
            }
            Stmt::Dir { name, args, .. } if name == "proxy_cache_path" => {
                let zone = parse_cache_path("proxy_cache_path", args, &placed, base)?;
                remember_cache_zone(
                    &mut caches,
                    &mut cache_path_claims,
                    zone,
                    CachePathKind::Proxy,
                    &placed,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "fastcgi_cache_path" => {
                let zone = parse_cache_path("fastcgi_cache_path", args, &placed, base)?;
                remember_cache_zone(
                    &mut caches,
                    &mut cache_path_claims,
                    zone,
                    CachePathKind::Fastcgi,
                    &placed,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "scgi_cache_path" => {
                let zone = parse_cache_path("scgi_cache_path", args, &placed, base)?;
                remember_cache_zone(
                    &mut caches,
                    &mut cache_path_claims,
                    zone,
                    CachePathKind::Scgi,
                    &placed,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "uwsgi_cache_path" => {
                let zone = parse_cache_path("uwsgi_cache_path", args, &placed, base)?;
                remember_cache_zone(
                    &mut caches,
                    &mut cache_path_claims,
                    zone,
                    CachePathKind::Uwsgi,
                    &placed,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_proxy_directive(name) => {
                apply_proxy(
                    name,
                    args,
                    &placed,
                    &mut inherit.proxy,
                    &known,
                    base,
                    limits,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_grpc_directive(name) => {
                apply_grpc(name, args, &placed, &mut inherit.grpc, base, &known, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_app_directive(name) => {
                apply_app(name, args, &placed, &mut inherit.apps, &known, base)?;
            }
            Stmt::Dir { name, args, .. } if is_server_core_directive(name) => {
                apply_server_core(name, args, &placed, &mut inherit.reply)?;
            }
            Stmt::Dir { name, args, .. } if is_reply_directive(name) => {
                apply_reply(name, args, &placed, &mut inherit.reply, &known, base)?;
            }
            Stmt::Dir { name, args, .. } if is_body_directive(name) => {
                apply_body(name, args, &placed, &mut inherit.body, &known)?;
            }
            Stmt::Dir { name, args, .. } if name == "rewrite_log" => {
                rewrite_log = on_off(args, &placed, name)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "charset_map" => {
                parse_charset_map(args, body, &placed, &mut inherit.body.charset_maps)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "map" => {
                let map = parse_map(args, body, &placed, &known, VarScope::Http)?;
                claim_var(&mut owners, &map.dest, "map", &placed)?;
                http_vars.maps.push(map);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "geo" => {
                let geo = parse_geo(args, body, &placed, &known, VarScope::Http)?;
                claim_var(&mut owners, &geo.dest, "geo", &placed)?;
                http_vars.geos.push(geo);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "split_clients" => {
                let split = parse_split(args, body, &placed, &known, VarScope::Http)?;
                claim_var(&mut owners, &split.dest, "split", &placed)?;
                http_vars.splits.push(split);
            }
            Stmt::Dir { name, args, .. } if name == "limit_conn_zone" => {
                let (key, zone, size) = conn_zone(args, &placed, &known)?;
                if zones.conn(&zone).is_some() {
                    return Err(placed.invalid(format!("zone {zone} повторяется")));
                }
                zones.insert_conn(zone, key, size);
            }
            Stmt::Dir { name, args, .. } if name == "limit_req_zone" => {
                let (key, zone, size, rate) = req_zone(args, &placed, &known)?;
                if zones.req(&zone).is_some() {
                    return Err(placed.invalid(format!("zone {zone} повторяется")));
                }
                zones.insert_req(zone, key, size, rate);
            }
            Stmt::Dir { name, args, .. } if is_access_directive(name) => {
                apply_access(
                    name,
                    args,
                    &placed,
                    base,
                    &mut inherit.access,
                    &known,
                    &mut owners,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_http2_directive(name) => {
                apply_http2(name, args, &placed, &mut inherit.http2)?;
            }
            Stmt::Dir { name, args, .. } if is_http3_directive(name) => {
                apply_http3(name, args, &placed, &mut inherit.http3)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "otel_exporter" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у otel_exporter нет аргументов"));
                }
                if inherit.extra.otel_exporter.is_some() {
                    return Err(placed.invalid("otel_exporter повторяется"));
                }
                inherit.extra.otel_exporter = Some(parse_otel_exporter(body, base, &placed)?);
                inherit.extra.otel_present = true;
            }
            Stmt::Dir { name, args, .. } if is_extra_directive(name) => {
                apply_extra(
                    name,
                    args,
                    &placed,
                    ExtraAt::Http,
                    base,
                    &known,
                    &mut inherit.extra,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "acme_shared_zone" => {
                if args.len() > 1 || args.first().is_some_and(|arg| !arg.starts_with("zone=")) {
                    return Err(placed.invalid("acme_shared_zone"));
                }
            }
            Stmt::Dir { name, args, .. } if name == "acme_dns_port" => {
                if dns_port_set {
                    return Err(placed.invalid("acme_dns_port повторяется"));
                }
                let value = one_string(args, &placed)?;
                dns_listen = crate::acme::parse_listen(&value)
                    .ok_or_else(|| placed.invalid("acme_dns_port"))?;
                dns_port_set = true;
            }
            Stmt::Dir { name, args, .. } if name == "acme_dns_ttl" => {
                if dns_ttl_set {
                    return Err(placed.invalid("acme_dns_ttl повторяется"));
                }
                let value = one_string(args, &placed)?;
                dns_ttl = value
                    .parse::<u32>()
                    .ok()
                    .filter(|ttl| *ttl <= 2_147_483_647)
                    .ok_or_else(|| placed.invalid("acme_dns_ttl"))?;
                dns_ttl_set = true;
            }
            other => return Err(reject(other)),
        }
    }
    limits.dns_listen = dns_listen;
    limits.dns_ttl = dns_ttl;
    inherit.proxy.commit_resolver();
    for stmt in body {
        let placed = place_of(stmt);
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "acme_issuer" {
                let (issuer_name, issuer) = parse_issuer(args, body, base, &placed)?;
                if issuers.insert(issuer_name.clone(), issuer).is_some() {
                    return Err(placed.invalid(format!("acme_issuer {issuer_name} повторяется")));
                }
            }
        }
    }
    for stmt in body {
        let placed = place_of(stmt);
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "upstream" {
                let (group_name, group, zone) = parse_upstream(
                    args,
                    body,
                    &placed,
                    inherit.proxy.resolver.as_ref(),
                    inherit.proxy.resolver_timeout,
                    true,
                )?;
                if upstreams.insert(group_name.clone(), group).is_some() {
                    return Err(placed.invalid(format!("upstream {group_name} повторяется")));
                }
                if let Some(zone) = zone {
                    upstream_zones.push(zone);
                }
            }
        }
    }
    finish_upstream_zones(&upstream_zones)?;
    for stmt in body {
        let placed = place_of(stmt);
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "server" {
                if !args.is_empty() {
                    return Err(placed.invalid("у server нет аргументов"));
                }
                servers.push(parse_server(
                    body,
                    &inherit,
                    limits,
                    base,
                    &known,
                    &log_known,
                    &mut owners,
                    rewrite_log,
                )?);
            }
        }
    }
    if servers.is_empty() {
        return Err(ConfigError::Invalid("нет блока server".into()));
    }
    // charset_map живёт в http целиком и не зависит от порядка: итоговые
    // таблицы раскладываются во все server/location, и только после этого
    // проверяются имена charset/source_charset (директива могла стоять до
    // charset_map).
    let charset_maps = inherit.body.charset_maps.clone();
    for server in &mut servers {
        server.body.charset_maps = charset_maps.clone();
        for location in &mut server.locations {
            location.body.charset_maps = charset_maps.clone();
        }
    }
    for server in &servers {
        validate_charset_body(&server.body, &charset_maps)?;
        for location in &server.locations {
            validate_charset_body(&location.body, &charset_maps)?;
        }
    }
    if let Some(src) = &inherit.extra.geo_country {
        http_vars.geoip.install_country(&src.path).map_err(|_| {
            ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
        })?;
    }
    if let Some(src) = &inherit.extra.geo_city {
        http_vars.geoip.install_city(&src.path).map_err(|_| {
            ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
        })?;
    }
    if let Some(src) = &inherit.extra.geo_org {
        http_vars.geoip.install_org(&src.path).map_err(|_| {
            ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
        })?;
    }
    http_vars.geoip.set_proxies(
        inherit.extra.geo_proxy.clone(),
        inherit.extra.geo_proxy_recursive.unwrap_or(false),
    );
    let any_otel_trace = servers.iter().any(|server| {
        server.extra.otel.trace.is_some()
            || server
                .locations
                .iter()
                .any(|location| location.extra.otel.trace.is_some())
    });
    if any_otel_trace && inherit.extra.otel_exporter.is_none() {
        return Err(ConfigError::Invalid(
            "любое явное otel_trace требует otel_exporter в http".to_string(),
        ));
    }
    let otel_present = inherit.extra.otel_present
        || servers.iter().any(|server| {
            server.extra.otel_present
                || server
                    .locations
                    .iter()
                    .any(|location| location.extra.otel.present)
        });
    http_vars.otel = OtelGlobal {
        service_name: inherit
            .extra
            .otel_service
            .clone()
            .unwrap_or_else(|| crate::otel::config::DEFAULT_SERVICE_NAME.to_string()),
        resource_attrs: inherit.extra.otel_resource.clone(),
        exporter: inherit.extra.otel_exporter.clone(),
        present: otel_present,
    };
    let zones = Arc::new(zones);
    let (endpoints, jobs) = assemble(servers, &upstreams, &issuers, &zones, &caches, limits)?;
    Ok((
        endpoints,
        jobs,
        zones,
        Arc::new(http_vars),
        inherit.reply.error_log.clone(),
    ))
}

struct IssuerDraft {
    directory: String,
    state: Option<PathBuf>,
    contact: Option<String>,
    account_key: Option<PathBuf>,
    challenge: crate::acme::ChallengeKind,
}

fn parse_issuer(
    args: &[String],
    body: &[Stmt],
    base: &Path,
    placed: &Placed,
) -> Result<(String, IssuerDraft), ConfigError> {
    let name = one_string(args, placed)?;
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
    {
        return Err(placed.invalid("имя acme_issuer"));
    }
    let mut directory = None;
    let mut state: Option<Option<PathBuf>> = None;
    let mut contact = None;
    let mut account_key = None;
    let mut terms = false;
    let mut challenge_set = false;
    let mut challenge = crate::acme::ChallengeKind::Http01;
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "uri" => {
                if directory.is_some() {
                    return Err(placed.invalid("uri повторяется"));
                }
                let value = one_string(args, &placed)?;
                if !(value.starts_with("https://") || crate::acme::loopback_directory(&value)) {
                    return Err(placed.invalid("uri acme должен быть https"));
                }
                directory = Some(value);
            }
            Stmt::Dir { name, args, .. } if name == "state_path" => {
                if state.is_some() {
                    return Err(placed.invalid("state_path повторяется"));
                }
                let value = one_string(args, &placed)?;
                if value == "off" {
                    state = Some(None);
                } else {
                    state = Some(Some(config_file(base, &value, &placed, name)?));
                }
            }
            Stmt::Dir { name, args, .. } if name == "accept_terms_of_service" => {
                if !args.is_empty() {
                    return Err(placed.invalid("accept_terms_of_service"));
                }
                terms = true;
            }
            Stmt::Dir { name, args, .. } if name == "challenge" => {
                if challenge_set {
                    return Err(placed.invalid("challenge повторяется"));
                }
                challenge_set = true;
                let value = one_string(args, &placed)?;
                challenge = match value.as_str() {
                    "http-01" | "http" => crate::acme::ChallengeKind::Http01,
                    "tls-alpn-01" | "tls-alpn" => crate::acme::ChallengeKind::TlsAlpn01,
                    "dns-01" | "dns" => crate::acme::ChallengeKind::Dns01,
                    _ => {
                        return Err(
                            placed.invalid("challenge: эта проверка есть в nginx, у нас пока нет")
                        );
                    }
                };
            }
            Stmt::Dir { name, args, .. } if name == "contact" => {
                if contact.is_some() {
                    return Err(placed.invalid("contact повторяется"));
                }
                let value = one_string(args, &placed)?;
                if !value.starts_with("mailto:") || value.contains(['\r', '\n', ' ']) {
                    return Err(placed.invalid("contact"));
                }
                contact = Some(value);
            }
            Stmt::Dir { name, args, .. } if name == "account_key" => {
                if account_key.is_some() {
                    return Err(placed.invalid("account_key повторяется"));
                }
                let value = one_string(args, &placed)?;
                if value == "ecdsa:256" {
                    account_key = Some(None);
                } else if value.starts_with("ecdsa:") || value.starts_with("rsa:") {
                    return Err(
                        placed.invalid("account_key: этот ключ есть в nginx, у нас пока нет")
                    );
                } else {
                    account_key = Some(Some(config_file(base, &value, &placed, name)?));
                }
            }
            Stmt::Dir { name, args, .. } if name == "ssl_verify" => {
                let value = one_string(args, &placed)?;
                if value != "on" {
                    return Err(placed.invalid("ssl_verify off не принимается"));
                }
            }
            Stmt::Dir { name, args, .. } if name == "common_name_in_csr" => {
                let value = one_string(args, &placed)?;
                if value != "off" {
                    return Err(placed.invalid("common_name_in_csr есть в nginx, у нас пока нет"));
                }
            }
            Stmt::Dir { name, .. }
                if matches!(
                    name.as_str(),
                    "external_account_key"
                        | "profile"
                        | "preferred_chain"
                        | "ssl_trusted_certificate"
                ) =>
            {
                return Err(placed.invalid(format!("{name} есть в nginx, у нас пока нет")));
            }
            other => return Err(reject(other)),
        }
    }
    if !terms {
        return Err(placed.invalid("нет accept_terms_of_service"));
    }
    let directory = directory.ok_or_else(|| placed.invalid("нет uri"))?;
    let state = match state {
        Some(value) => value,
        None => Some(base.join(format!("acme_{name}"))),
    };
    let account_key = account_key.flatten();
    Ok((
        name,
        IssuerDraft {
            directory,
            state,
            contact,
            account_key,
            challenge,
        },
    ))
}

fn parse_acme_certificate(
    args: &[String],
    placed: &Placed,
) -> Result<(String, Option<Vec<String>>), ConfigError> {
    let Some(issuer) = args.first() else {
        return Err(placed.invalid("acme_certificate"));
    };
    if issuer.is_empty() {
        return Err(placed.invalid("acme_certificate"));
    }
    let mut names = Vec::new();
    for arg in &args[1..] {
        if let Some(alg) = arg.strip_prefix("key=") {
            if alg != "ecdsa:256" {
                return Err(
                    placed.invalid("acme_certificate: этот ключ есть в nginx, у нас пока нет")
                );
            }
            continue;
        }
        if !dns_name(arg) && !wildcard_dns_name(arg) {
            return Err(placed.invalid("acme_certificate: имя"));
        }
        names.push(arg.to_ascii_lowercase());
    }
    let names = if names.is_empty() { None } else { Some(names) };
    Ok((issuer.clone(), names))
}

fn wildcard_dns_name(name: &str) -> bool {
    name.strip_prefix("*.")
        .is_some_and(|rest| dns_name(rest) && !rest.is_empty())
}

fn dns_name(name: &str) -> bool {
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty()
        && name.len() <= 253
        && !name.contains('*')
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn assemble(
    servers: Vec<BuiltServer>,
    upstreams: &BTreeMap<String, Arc<Group>>,
    issuers: &BTreeMap<String, IssuerDraft>,
    zones: &Zones,
    caches: &BTreeMap<String, Arc<CacheZone>>,
    limits: &mut Limits,
) -> Result<(Vec<super::Endpoint>, Vec<crate::acme::Job>), ConfigError> {
    let mut order = Vec::new();
    let mut groups: BTreeMap<SocketAddr, Vec<BuiltServer>> = BTreeMap::new();
    for server in servers {
        let addr = server
            .listen
            .ok_or_else(|| ConfigError::Invalid("нет listen".into()))?;
        if !order.contains(&addr) {
            order.push(addr);
        }
        groups.entry(addr).or_default().push(server);
    }
    check_ocsp_cache_zones(groups.values().flatten())?;
    let mut endpoints = Vec::new();
    let mut jobs = Vec::new();
    for addr in order {
        let group = groups.remove(&addr).unwrap_or_default();
        let (endpoint, more) =
            finish_group(addr, group, upstreams, issuers, zones, caches, limits)?;
        endpoints.push(endpoint);
        jobs.extend(more);
    }
    let http_jobs = jobs
        .iter()
        .any(|job| job.challenge == crate::acme::ChallengeKind::Http01);
    if http_jobs {
        let plain: Vec<u16> = endpoints
            .iter()
            .filter(|endpoint| endpoint.tls.is_none())
            .map(|endpoint| endpoint.listen.port())
            .collect();
        if plain.is_empty() {
            return Err(ConfigError::Invalid("для acme нужен listen без ssl".into()));
        }
        let public_ca = jobs.iter().any(|job| {
            job.challenge == crate::acme::ChallengeKind::Http01
                && !crate::acme::loopback_directory(&job.directory)
        });
        if public_ca && !plain.contains(&80) {
            return Err(ConfigError::Invalid("для acme нужен listen 80".into()));
        }
    }
    Ok((endpoints, jobs))
}

fn finish_group(
    addr: SocketAddr,
    mut servers: Vec<BuiltServer>,
    upstreams: &BTreeMap<String, Arc<Group>>,
    issuers: &BTreeMap<String, IssuerDraft>,
    zones: &Zones,
    caches: &BTreeMap<String, Arc<CacheZone>>,
    limits: &mut Limits,
) -> Result<(super::Endpoint, Vec<crate::acme::Job>), ConfigError> {
    if servers.is_empty() {
        return Err(ConfigError::Invalid("нет listen".into()));
    }
    let ssl = servers[0].ssl;
    if servers.iter().any(|server| server.ssl != ssl) {
        return Err(ConfigError::Invalid(
            "listen ssl различается на одном адресе".into(),
        ));
    }
    let mut names_seen = BTreeSet::new();
    let mut defaults = 0u32;
    for server in &servers {
        if server.default {
            defaults += 1;
        }
        for name in &server.names {
            if !names_seen.insert(name.clone()) {
                return Err(ConfigError::Invalid(format!(
                    "имя сервера повторяется ({name})"
                )));
            }
        }
    }
    if defaults > 1 {
        return Err(ConfigError::Invalid(
            "серверов по умолчанию больше одного".into(),
        ));
    }
    if defaults == 0 {
        servers[0].default = true;
    }
    let protocols = same_value(
        servers.iter().map(|server| server.ssl_draft.protocols),
        "ssl_protocols различается на одном адресе",
    )?;
    let verify_client = same_value(
        servers.iter().map(|server| server.ssl_draft.verify_client),
        "ssl_verify_client различается на одном адресе",
    )?;
    let client_ca = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.client_ca.clone()),
        "ssl_client_certificate различается на одном адресе",
    )?;
    let trusted_ca = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.trusted_ca.clone()),
        "ssl_trusted_certificate различается на одном адресе",
    )?;
    let crl = same_value(
        servers.iter().map(|server| server.ssl_draft.crl.clone()),
        "ssl_crl различается на одном адресе",
    )?;
    let ocsp = same_value(
        servers.iter().map(|server| server.ssl_draft.ocsp),
        "ssl_ocsp различается на одном адресе",
    )?;
    let ocsp_responder = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.ocsp_responder.clone()),
        "ssl_ocsp_responder различается на одном адресе",
    )?;
    let ocsp_cache = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.ocsp_cache.clone()),
        "ssl_ocsp_cache различается на одном адресе",
    )?;
    let ciphers = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.ciphers.clone()),
        "ssl_ciphers различается на одном адресе",
    )?;
    let prefer_server_ciphers = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.prefer_server_ciphers),
        "ssl_prefer_server_ciphers различается на одном адресе",
    )?;
    let curves = same_value(
        servers.iter().map(|server| server.ssl_draft.curves.clone()),
        "ssl_ecdh_curve различается на одном адресе",
    )?;
    let session_cache = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.sessions.cache.clone()),
        "ssl_session_cache различается на одном адресе",
    )?;
    let session_timeout = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.sessions.timeout),
        "ssl_session_timeout различается на одном адресе",
    )?;
    let session_tickets = same_value(
        servers
            .iter()
            .map(|server| server.ssl_draft.sessions.tickets),
        "ssl_session_tickets различается на одном адресе",
    )?;
    let http2 = same_value(
        servers
            .iter()
            .map(|server| finish_http2(&server.http2, server.listen_http2))
            .collect::<Result<Vec<_>, _>>()?
            .into_iter(),
        "http2 различается на одном адресе",
    )?;
    let quic = same_value(
        servers.iter().map(|server| server.listen_quic),
        "quic различается на одном адресе",
    )?;
    let http3 = same_value(
        servers
            .iter()
            .map(|server| finish_http3(&server.http3, server.listen_quic)),
        "http3 различается на одном адресе",
    )?;
    let proxy_protocol = same_value(
        servers.iter().map(|server| server.listen_proxy_protocol),
        "listen proxy_protocol различается на одном адресе",
    )?;
    let backlog = same_value(
        servers.iter().map(|server| server.listen_backlog),
        "listen backlog различается на одном адресе",
    )?;
    let ipv6only = same_value(
        servers.iter().map(|server| server.listen_ipv6only),
        "listen ipv6only различается на одном адресе",
    )?;
    let reuseport = same_value(
        servers.iter().map(|server| server.listen_reuseport),
        "listen reuseport различается на одном адресе",
    )?;
    let rcvbuf = same_value(
        servers.iter().map(|server| server.listen_rcvbuf),
        "listen rcvbuf различается на одном адресе",
    )?;
    let sndbuf = same_value(
        servers.iter().map(|server| server.listen_sndbuf),
        "listen sndbuf различается на одном адресе",
    )?;
    let so_keepalive = same_value(
        servers.iter().map(|server| server.listen_so_keepalive),
        "listen so_keepalive различается на одном адресе",
    )?;
    // PROXY protocol читается до HTTP/TLS, поэтому для TLS-порта (и QUIC/HTTP3)
    // он потребовал бы отдельной pre-TLS обработки. Честно отвергаем.
    if proxy_protocol && (ssl || quic || http3.on) {
        return Err(ConfigError::Invalid(
            "listen proxy_protocol несовместим с ssl/quic/http3 (только plain HTTP)".into(),
        ));
    }
    let mut sites = Vec::with_capacity(servers.len());
    let mut identities = Vec::new();
    let mut staple_refresh = Vec::new();
    let mut pending = Vec::new();
    for server in servers {
        if let Some(issuer_name) = &server.acme_issuer {
            if !ssl {
                return Err(ConfigError::Invalid(
                    "acme_certificate без listen ssl".into(),
                ));
            }
            let issuer = issuers
                .get(issuer_name)
                .ok_or_else(|| ConfigError::Invalid(format!("нет acme_issuer {issuer_name}")))?;
            let names = server
                .acme_names
                .clone()
                .unwrap_or_else(|| server.names.clone());
            if names.is_empty() {
                return Err(ConfigError::Invalid("acme_certificate без имени".into()));
            }
            if issuer.challenge != crate::acme::ChallengeKind::Dns01
                && names.iter().any(|name| name.contains('*'))
            {
                return Err(ConfigError::Invalid("acme_certificate: имя".into()));
            }
            pending.push((
                issuer,
                names,
                server.default,
                server.ssl_draft.stapling.clone(),
                server.ssl_draft.stapling_enabled.unwrap_or(false),
                server.ssl_draft.stapling_verify.unwrap_or(false),
                server.ssl_draft.stapling_responder.clone(),
            ));
        } else if ssl {
            let cert = server
                .ssl_draft
                .certificate
                .clone()
                .ok_or_else(|| ConfigError::Invalid("ssl без сертификата или ключа".into()))?;
            let key = server
                .ssl_draft
                .key
                .clone()
                .ok_or_else(|| ConfigError::Invalid("ssl без сертификата или ключа".into()))?;
            identities.push(crate::tls::Identity {
                names: server.names.clone(),
                default: server.default,
                cert: cert.clone(),
                key,
                stapling: http_stapling(&server.ssl_draft, &cert),
            });
            if let Some(target) =
                network_staple_refresh(&server.ssl_draft, &cert, &server.names, server.default)
            {
                staple_refresh.push(target);
            }
        }
        sites.push(finish_server(server, upstreams, zones, caches)?);
    }
    if quic {
        if !ssl || identities.is_empty() {
            return Err(ConfigError::Invalid("quic без сертификата".into()));
        }
        let (_, tls13) = protocols.unwrap_or((true, true));
        if !tls13 {
            return Err(ConfigError::Invalid("HTTP/3 требует TLSv1.3".into()));
        }
    }
    let tls = if ssl {
        let (tls12, tls13) = protocols.unwrap_or((true, true));
        let request = crate::tls::TlsRequest {
            identities,
            tls12,
            tls13,
            client_ca,
            trusted_ca,
            verify_client: verify_client.unwrap_or(crate::tls::ClientVerify::Off),
            ocsp: ocsp.unwrap_or(crate::tls::ClientOcsp::Off),
            ocsp_responder,
            ocsp_cache: ocsp_cache.unwrap_or(crate::tls::OcspCache::Off),
            crl,
            http2: http2.on,
            alpn: None,
            acme_tls_alpn: pending
                .iter()
                .any(|(issuer, ..)| issuer.challenge == crate::acme::ChallengeKind::TlsAlpn01),
            staple_refresh,
            ciphers,
            prefer_server_ciphers: prefer_server_ciphers.unwrap_or(false),
            curves: curves.unwrap_or_default(),
            sessions: crate::tls::SessionSettings {
                cache: session_cache,
                timeout: session_timeout,
                tickets: session_tickets,
            },
        };
        let setup = if request.identities.is_empty() {
            crate::tls::build_without_identities(request).map_err(ConfigError::Invalid)?
        } else {
            crate::tls::build(request).map_err(ConfigError::Invalid)?
        };
        for warning in &setup.warnings {
            limits.warnings.insert(warning.clone());
        }
        let mut jobs = Vec::new();
        for (
            issuer,
            names,
            default,
            stapling,
            stapling_enabled,
            stapling_verify,
            stapling_responder,
        ) in pending
        {
            jobs.push(crate::acme::Job {
                directory: issuer.directory.clone(),
                state: issuer.state.clone(),
                memory: std::sync::Arc::new(std::sync::Mutex::new(
                    crate::acme::AcmeMemory::default(),
                )),
                contact: issuer.contact.clone(),
                account_key: issuer.account_key.clone(),
                challenge: issuer.challenge,
                names,
                slots: std::sync::Arc::clone(&setup.slots),
                default_server: default,
                stapling,
                stapling_enabled,
                stapling_verify,
                stapling_responder,
            });
        }
        Some((setup, jobs))
    } else {
        None
    };
    let (tls, jobs) = match tls {
        Some((setup, jobs)) => (Some(setup), jobs),
        None => (None, Vec::new()),
    };
    Ok((
        super::Endpoint {
            listen: addr,
            sites,
            tls,
            http2,
            http3,
            proxy_protocol,
            backlog,
            ipv6only,
            reuseport,
            rcvbuf,
            sndbuf,
            so_keepalive,
        },
        jobs,
    ))
}

fn same_value<T: PartialEq>(
    values: impl Iterator<Item = T>,
    message: &str,
) -> Result<T, ConfigError> {
    let mut values = values;
    let Some(first) = values.next() else {
        return Err(ConfigError::Invalid("нет listen".into()));
    };
    for value in values {
        if value != first {
            return Err(ConfigError::Invalid(message.into()));
        }
    }
    Ok(first)
}

struct BuiltServer {
    names: Vec<String>,
    default: bool,
    listen: Option<SocketAddr>,
    ssl: bool,
    listen_http2: bool,
    listen_quic: bool,
    listen_proxy_protocol: bool,
    listen_backlog: Option<u32>,
    listen_ipv6only: Option<bool>,
    listen_reuseport: bool,
    listen_rcvbuf: Option<usize>,
    listen_sndbuf: Option<usize>,
    listen_so_keepalive: Option<crate::config::KeepAlive>,
    ssl_draft: SslDraft,
    /// В этом server явно стояла хотя бы одна ssl-директива (а не только
    /// унаследованная из http).
    ssl_explicit: bool,
    acme_issuer: Option<String>,
    acme_names: Option<Vec<String>>,
    redirect: Option<super::ReturnTo>,
    script: Vec<Op>,
    rewrite_log: bool,
    root: Option<String>,
    alias: Option<String>,
    index: Option<Vec<String>>,
    try_files: Option<Vec<String>>,
    error_page: Option<BTreeMap<String, String>>,
    locations: Vec<BuiltLocation>,
    reply: ReplyDraft,
    body: BodyDraft,
    access: AccessDraft,
    http2: Http2Draft,
    http3: Http3Draft,
    extra: ExtraDraft,
}

struct BuiltLocation {
    kind: LocationKind,
    root: Option<String>,
    alias: Option<String>,
    index: Option<Vec<String>>,
    try_files: Option<Vec<String>>,
    error_page: Option<BTreeMap<String, String>>,
    pass: Option<ParsedPass>,
    grpc: Option<ParsedGrpc>,
    app: Option<ParsedApp>,
    draft: ProxyDraft,
    grpc_draft: GrpcDraft,
    app_draft: AppsDraft,
    reply: ReplyDraft,
    body: BodyDraft,
    access: AccessDraft,
    script: Vec<Op>,
    rewrite_log: bool,
    extra: ExtraDraft,
}

#[allow(clippy::too_many_arguments)]
fn parse_server(
    body: &[Stmt],
    inherit: &Inherit,
    limits: &mut Limits,
    base: &Path,
    known: &HashSet<String>,
    log_known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
    rewrite_log: bool,
) -> Result<BuiltServer, ConfigError> {
    let mut server = BuiltServer {
        names: Vec::new(),
        default: false,
        listen: None,
        ssl: false,
        listen_http2: false,
        listen_quic: false,
        listen_proxy_protocol: false,
        listen_backlog: None,
        listen_ipv6only: None,
        listen_reuseport: false,
        listen_rcvbuf: None,
        listen_sndbuf: None,
        listen_so_keepalive: None,
        ssl_draft: SslDraft::default(),
        ssl_explicit: false,
        acme_issuer: None,
        acme_names: None,
        redirect: None,
        script: Vec::new(),
        rewrite_log,
        root: inherit.root.clone(),
        alias: None,
        index: inherit.index.clone(),
        try_files: None,
        error_page: inherit.error_page.clone(),
        locations: Vec::new(),
        reply: child_reply(&inherit.reply),
        body: child_body(&inherit.body),
        access: child_access(&inherit.access),
        http2: inherit.http2.clone(),
        http3: child_http3(&inherit.http3),
        extra: child_extra(&inherit.extra),
    };
    let mut draft = child_draft(&inherit.proxy);
    let mut grpc_draft = child_grpc(&inherit.grpc);
    let mut apps_draft = child_apps(&inherit.apps);
    for stmt in body {
        if let Stmt::Block { name, .. } = stmt {
            if name == "location" {
                continue;
            }
        }
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "listen" => {
                let spec = parse_listen(args, &placed)?;
                if let Some(existing) = server.listen {
                    if existing != spec.addr
                        || server.ssl != spec.ssl
                        || server.listen_http2 != spec.http2
                        || server.listen_quic != spec.quic
                        || server.listen_proxy_protocol != spec.proxy_protocol
                        || server.listen_backlog != spec.backlog
                        || server.listen_ipv6only != spec.ipv6only
                        || server.listen_reuseport != spec.reuseport
                        || server.listen_rcvbuf != spec.rcvbuf
                        || server.listen_sndbuf != spec.sndbuf
                        || server.listen_so_keepalive != spec.so_keepalive
                    {
                        return Err(placed.invalid("listen задан по-разному"));
                    }
                } else {
                    server.listen = Some(spec.addr);
                    server.ssl = spec.ssl;
                    server.listen_http2 = spec.http2;
                    server.listen_quic = spec.quic;
                    server.listen_proxy_protocol = spec.proxy_protocol;
                    server.listen_backlog = spec.backlog;
                    server.listen_ipv6only = spec.ipv6only;
                    server.listen_reuseport = spec.reuseport;
                    server.listen_rcvbuf = spec.rcvbuf;
                    server.listen_sndbuf = spec.sndbuf;
                    server.listen_so_keepalive = spec.so_keepalive;
                }
                if spec.default_server {
                    server.default = true;
                }
            }
            Stmt::Dir { name, args, .. } if is_ssl_directive(name) => {
                apply_ssl(name, args, &placed, base, &mut server.ssl_draft)?;
                server.ssl_explicit = true;
            }
            Stmt::Dir { name, args, .. } if name == "acme_certificate" => {
                let (issuer, names) = parse_acme_certificate(args, &placed)?;
                if server.acme_issuer.is_some() {
                    return Err(placed.invalid("acme_certificate повторяется"));
                }
                server.acme_issuer = Some(issuer);
                server.acme_names = names;
            }
            Stmt::Dir { name, args, .. } if name == "return" => {
                if server.redirect.is_some() {
                    return Err(placed.invalid("return повторяется"));
                }
                server.redirect = Some(parse_return(args, &placed, known)?);
            }
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                let names = server_names(args, &placed)?;
                server.names.extend(names);
            }
            Stmt::Dir { name, args, .. } if name == "root" => {
                let value = one_string(args, &placed)?;
                reject_var_path(&value, &placed, name)?;
                server.root = Some(value);
                server.alias = None;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "types" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у types нет аргументов"));
                }
                apply_types_block(body, &mut server.reply)?;
            }
            Stmt::Dir { name, args, .. } if name == "default_type" => {
                apply_default_type(args, &placed, &mut server.reply)?;
            }
            Stmt::Dir { name, args, .. } if is_compat_hint_name(name) => {
                apply_compat_hint(name, args, &placed, HintScope::Server, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_script_directive(name) => {
                server
                    .script
                    .push(parse_script_dir(name, args, &placed, known, owners)?);
            }
            Stmt::Dir { name, args, .. } if name == "rewrite_log" => {
                server.rewrite_log = on_off(args, &placed, name)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "if" => {
                server
                    .script
                    .push(parse_if(args, body, &placed, known, owners)?);
            }
            Stmt::Dir { name, args, .. } if name == "index" => {
                server.index = Some(index_args(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "try_files" => {
                server.try_files = Some(args.clone());
            }
            Stmt::Dir { name, args, .. } if name == "error_page" => {
                merge_error_page(&mut server.error_page, args, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "error_log" => {
                apply_error_log(
                    args,
                    &placed,
                    limits,
                    &mut server.reply.error_log,
                    &mut server.reply.error_log_own,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_access_log(args, &placed, &mut server.reply, limits, log_known)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_max_body_size" => {
                let value = one_size(args, &placed)?;
                Limits::set(&mut limits.body, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_header_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.header_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_body_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.body_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "send_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.write_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "large_client_header_buffers" => {
                return Err(placed.invalid("директива large_client_header_buffers не в этом блоке"));
            }
            Stmt::Dir { name, args, .. } if is_proxy_directive(name) => {
                apply_proxy(name, args, &placed, &mut draft, known, base, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_grpc_directive(name) => {
                apply_grpc(name, args, &placed, &mut grpc_draft, base, known, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_app_directive(name) => {
                apply_app(name, args, &placed, &mut apps_draft, known, base)?;
            }
            Stmt::Dir { name, args, .. } if is_server_core_directive(name) => {
                apply_server_core(name, args, &placed, &mut server.reply)?;
            }
            Stmt::Dir { name, args, .. } if is_reply_directive(name) => {
                apply_reply(name, args, &placed, &mut server.reply, known, base)?;
            }
            Stmt::Dir { name, args, .. } if is_body_directive(name) => {
                apply_body(name, args, &placed, &mut server.body, known)?;
            }
            Stmt::Dir { name, args, .. } if is_access_directive(name) => {
                apply_access(name, args, &placed, base, &mut server.access, known, owners)?;
            }
            Stmt::Dir { name, args, .. } if is_http2_directive(name) => {
                apply_http2(name, args, &placed, &mut server.http2)?;
            }
            Stmt::Dir { name, args, .. } if is_http3_directive(name) => {
                apply_http3(name, args, &placed, &mut server.http3)?;
            }
            Stmt::Dir { name, args, .. } if is_extra_directive(name) => {
                apply_extra(
                    name,
                    args,
                    &placed,
                    ExtraAt::Server,
                    base,
                    known,
                    &mut server.extra,
                )?;
            }
            other => return Err(reject(other)),
        }
    }
    draft.commit_resolver();
    let reply_parent = server.reply.clone();
    let body_parent = server.body.clone();
    let access_parent = server.access.clone();
    for stmt in body {
        let placed = place_of(stmt);
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "location" {
                server.locations.push(parse_location_block(
                    args,
                    body,
                    limits,
                    &placed,
                    Inherited {
                        proxy: &draft,
                        grpc: &grpc_draft,
                        apps: &apps_draft,
                        reply: &reply_parent,
                        body: &body_parent,
                        access: &access_parent,
                        extra: &server.extra,
                    },
                    base,
                    &mut ScriptCtx {
                        known,
                        log_known,
                        owners,
                        rewrite_log: server.rewrite_log,
                    },
                )?);
            }
        }
    }
    server.ssl_draft = server.ssl_draft.over(&inherit.ssl);
    check_ssl(&server)?;
    Ok(server)
}

fn check_ssl(server: &BuiltServer) -> Result<(), ConfigError> {
    let ssl = &server.ssl_draft;
    if !server.ssl {
        if server.acme_issuer.is_some() {
            return Err(ConfigError::Invalid(
                "acme_certificate без listen ssl".into(),
            ));
        }
        // Унаследованные из http ssl_* директивы не делают обычный server
        // TLS-сервером и не являются ошибкой. Явная ssl-директива в server
        // без listen ssl по-прежнему отвергается.
        if server.ssl_explicit {
            return Err(ConfigError::Invalid("ssl-директива без listen ssl".into()));
        }
        return Ok(());
    }
    let has_files = ssl.certificate.is_some() || ssl.key.is_some();
    if has_files && server.acme_issuer.is_some() {
        return Err(ConfigError::Invalid(
            "ssl_certificate вместе с acme_certificate".into(),
        ));
    }
    if !has_files && server.acme_issuer.is_none() {
        return Err(ConfigError::Invalid("ssl без сертификата или ключа".into()));
    }
    if has_files && (ssl.certificate.is_none() || ssl.key.is_none()) {
        return Err(ConfigError::Invalid("ssl без сертификата или ключа".into()));
    }
    validate_ssl_policy(ssl)?;
    Ok(())
}

/// Общая проверка серверной TLS-политики для HTTP и stream: mTLS требует
/// доверенных CA, а конфликтующие параметры сессий отвергаются одинаково.
fn validate_ssl_policy(ssl: &SslDraft) -> Result<(), ConfigError> {
    let verify = ssl.verify_client.unwrap_or(crate::tls::ClientVerify::Off);
    let needs_clients = verify != crate::tls::ClientVerify::Off;
    let has_roots = ssl.client_ca.is_some() || ssl.trusted_ca.is_some();
    if needs_clients && !has_roots {
        return Err(ConfigError::Invalid(
            "ssl_verify_client on|optional без ssl_client_certificate или ssl_trusted_certificate"
                .into(),
        ));
    }
    if !needs_clients && has_roots {
        return Err(ConfigError::Invalid(
            "ssl_client_certificate/ssl_trusted_certificate без ssl_verify_client on|optional"
                .into(),
        ));
    }
    if !needs_clients && ssl.crl.is_some() {
        return Err(ConfigError::Invalid(
            "ssl_crl без ssl_verify_client on|optional".into(),
        ));
    }
    if !needs_clients
        && matches!(
            ssl.ocsp.unwrap_or(crate::tls::ClientOcsp::Off),
            crate::tls::ClientOcsp::On | crate::tls::ClientOcsp::Leaf
        )
    {
        return Err(ConfigError::Invalid(
            "ssl_ocsp без ssl_verify_client on|optional".into(),
        ));
    }
    if matches!(
        ssl.sessions.cache,
        Some(crate::tls::SessionCacheConfig::Off)
    ) && ssl.sessions.tickets == Some(true)
    {
        return Err(ConfigError::Invalid(
            "ssl_session_cache off несовместим с ssl_session_tickets on".into(),
        ));
    }
    if matches!(
        ssl.sessions.cache,
        Some(crate::tls::SessionCacheConfig::Off) | Some(crate::tls::SessionCacheConfig::None)
    ) && ssl.sessions.timeout.is_some()
    {
        return Err(ConfigError::Invalid(
            "ssl_session_timeout несовместим с ssl_session_cache off|none".into(),
        ));
    }
    Ok(())
}

struct Inherited<'a> {
    proxy: &'a ProxyDraft,
    grpc: &'a GrpcDraft,
    apps: &'a AppsDraft,
    reply: &'a ReplyDraft,
    body: &'a BodyDraft,
    access: &'a AccessDraft,
    extra: &'a ExtraDraft,
}

struct ScriptCtx<'a> {
    known: &'a HashSet<String>,
    log_known: &'a HashSet<String>,
    owners: &'a mut HashMap<String, &'static str>,
    rewrite_log: bool,
}

fn parse_location_block(
    args: &[String],
    body: &[Stmt],
    limits: &mut Limits,
    placed: &Placed,
    inherited: Inherited<'_>,
    base: &Path,
    script: &mut ScriptCtx<'_>,
) -> Result<BuiltLocation, ConfigError> {
    let kind = location_from_args(args, placed)?;
    let mut draft = child_draft(inherited.proxy);
    let mut grpc_draft = child_grpc(inherited.grpc);
    let mut apps_draft = child_apps(inherited.apps);
    let mut location = BuiltLocation {
        kind,
        root: None,
        alias: None,
        index: None,
        try_files: None,
        error_page: None,
        pass: None,
        grpc: None,
        app: None,
        draft: fresh_draft(),
        grpc_draft: fresh_grpc(),
        app_draft: fresh_apps(),
        reply: child_reply(inherited.reply),
        body: child_body(inherited.body),
        access: child_access(inherited.access),
        script: Vec::new(),
        rewrite_log: script.rewrite_log,
        extra: child_extra(inherited.extra),
    };
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "root" => {
                let value = one_string(args, &placed)?;
                reject_var_path(&value, &placed, name)?;
                location.root = Some(value);
                location.alias = None;
            }
            Stmt::Dir { name, args, .. } if name == "alias" => {
                let value = one_string(args, &placed)?;
                reject_var_path(&value, &placed, name)?;
                location.alias = Some(value);
                location.root = None;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "types" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у types нет аргументов"));
                }
                apply_types_block(body, &mut location.reply)?;
            }
            Stmt::Dir { name, args, .. } if name == "default_type" => {
                apply_default_type(args, &placed, &mut location.reply)?;
            }
            Stmt::Dir { name, args, .. } if is_compat_hint_name(name) => {
                apply_compat_hint(name, args, &placed, HintScope::Location, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_script_directive(name) => {
                location.script.push(parse_script_dir(
                    name,
                    args,
                    &placed,
                    script.known,
                    script.owners,
                )?);
            }
            Stmt::Dir { name, args, .. } if name == "rewrite_log" => {
                location.rewrite_log = on_off(args, &placed, name)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "if" => {
                location
                    .script
                    .push(parse_if(args, body, &placed, script.known, script.owners)?);
            }
            Stmt::Dir { name, args, .. } if name == "index" => {
                location.index = Some(index_args(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "try_files" => {
                location.try_files = Some(args.clone());
            }
            Stmt::Dir { name, args, .. } if name == "error_page" => {
                merge_error_page(&mut location.error_page, args, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "internal" => {
                if !args.is_empty() {
                    return Err(placed.invalid("internal не принимает аргументов"));
                }
                if location.access.internal {
                    return Err(placed.invalid("internal повторяется"));
                }
                location.access.internal = true;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "limit_except" => {
                apply_limit_except(
                    args,
                    body,
                    &placed,
                    base,
                    &mut location.access,
                    script.known,
                    script.owners,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "error_log" => {
                apply_error_log(
                    args,
                    &placed,
                    limits,
                    &mut location.reply.error_log,
                    &mut location.reply.error_log_own,
                )?;
            }
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_access_log(args, &placed, &mut location.reply, limits, script.log_known)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_max_body_size" => {
                let value = one_size(args, &placed)?;
                Limits::set(&mut limits.body, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "client_body_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.body_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "send_timeout" => {
                let value = one_time(args, &placed)?;
                Limits::set(&mut limits.write_timeout, value, &placed, name)?;
            }
            Stmt::Dir { name, args, .. } if name == "proxy_pass" => {
                if location.pass.is_some() {
                    return Err(placed.invalid("proxy_pass повторяется"));
                }
                if let Some(app) = &location.app {
                    return Err(placed.invalid(format!("proxy_pass вместе с {}", app.directive)));
                }
                location.pass = Some(parse_proxy_pass(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "grpc_pass" => {
                if location.grpc.is_some() {
                    return Err(placed.invalid("grpc_pass повторяется"));
                }
                if let Some(app) = &location.app {
                    return Err(placed.invalid(format!("grpc_pass вместе с {}", app.directive)));
                }
                location.grpc = Some(parse_grpc_pass(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if is_app_pass(name) => {
                parse_app_pass_into(name, args, &placed, &mut location)?;
            }
            Stmt::Dir { name, args, .. } if is_proxy_directive(name) => {
                apply_proxy(name, args, &placed, &mut draft, script.known, base, limits)?;
            }
            Stmt::Dir { name, args, .. } if is_grpc_directive(name) => {
                apply_grpc(
                    name,
                    args,
                    &placed,
                    &mut grpc_draft,
                    base,
                    script.known,
                    limits,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_app_directive(name) => {
                apply_app(name, args, &placed, &mut apps_draft, script.known, base)?;
            }
            Stmt::Dir { name, args, .. } if is_reply_directive(name) => {
                apply_reply(name, args, &placed, &mut location.reply, script.known, base)?;
            }
            Stmt::Dir { name, args, .. } if is_body_directive(name) => {
                apply_body(name, args, &placed, &mut location.body, script.known)?;
            }
            Stmt::Dir { name, args, .. } if is_access_directive(name) => {
                apply_access(
                    name,
                    args,
                    &placed,
                    base,
                    &mut location.access,
                    script.known,
                    script.owners,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_extra_directive(name) => {
                apply_extra(
                    name,
                    args,
                    &placed,
                    ExtraAt::Location,
                    base,
                    script.known,
                    &mut location.extra,
                )?;
            }
            other => return Err(reject(other)),
        }
    }
    if matches!(location.kind, LocationKind::Regex { .. }) && location.alias.is_some() {
        return Err(placed.invalid("alias у регулярного location не задаётся"));
    }
    draft.commit_resolver();
    location.draft = draft;
    location.grpc_draft = grpc_draft;
    location.app_draft = apps_draft;
    Ok(location)
}

fn location_from_args(args: &[String], placed: &Placed) -> Result<LocationKind, ConfigError> {
    match args {
        [path] => Ok(LocationKind::Prefix {
            path: check_location_path(path).map_err(|err| placed.wrap(err))?,
            skip_regex: false,
        }),
        [modifier, path] if modifier == "=" => Ok(LocationKind::Exact(
            check_location_path(path).map_err(|err| placed.wrap(err))?,
        )),
        [modifier, path] if modifier == "^~" => Ok(LocationKind::Prefix {
            path: check_location_path(path).map_err(|err| placed.wrap(err))?,
            skip_regex: true,
        }),
        [modifier, pattern] if modifier == "~" => Ok(LocationKind::Regex {
            ignore_case: false,
            compiled: compile_regex(pattern, false).map_err(|err| placed.wrap(err))?,
        }),
        [modifier, pattern] if modifier == "~*" => Ok(LocationKind::Regex {
            ignore_case: true,
            compiled: compile_regex(pattern, true).map_err(|err| placed.wrap(err))?,
        }),
        _ => Err(placed.invalid("location: модификатор и путь")),
    }
}

fn finish_server(
    server: BuiltServer,
    upstreams: &BTreeMap<String, Arc<Group>>,
    zones: &Zones,
    caches: &BTreeMap<String, Arc<CacheZone>>,
) -> Result<Site, ConfigError> {
    if server.redirect.is_some() {
        if !server.script.is_empty() {
            return Err(ConfigError::Invalid("return вместе с rewrite".into()));
        }
        if !server.locations.is_empty()
            || server.root.is_some()
            || server.alias.is_some()
            || server.try_files.is_some()
            || server.index.is_some()
            || server.error_page.is_some()
        {
            return Err(ConfigError::Invalid("return вместе с файлами".into()));
        }
        let mut server_extra = finish_extra(&server.extra);
        seal_referer_server_names(&mut server_extra, &server.names)?;
        let mut script = Vec::new();
        if let Some(policy) = server_extra.secure_link.clone() {
            script.push(crate::vars::Op::SetSecureLink(policy));
        }
        return Ok(Site {
            names: server.names,
            default: server.default,
            locations: Vec::new(),
            extra: server_extra,
            redirect: server.redirect,
            reply: Arc::new(finish_reply(&server.reply, &server.body)),
            access: finish_access(&server.access, zones)?,
            script,
            rewrite_log: server.rewrite_log,
        });
    }
    let server_files = files_of(
        &server.root,
        &server.alias,
        &server.index,
        &server.try_files,
        &server.error_page,
        None,
    )?;
    let root_kind = LocationKind::Prefix {
        path: "/".to_string(),
        skip_regex: false,
    };
    let server_reply = Arc::new(seal_reply(
        finish_reply(&server.reply, &server.body),
        server_files.as_ref(),
        &root_kind,
    ));
    let server_access = finish_access(&server.access, zones)?;
    let locations = if server.locations.is_empty() {
        let files = server_files
            .clone()
            .ok_or_else(|| ConfigError::Invalid("server без каталога и без location".into()))?;
        vec![Location {
            kind: LocationKind::Prefix {
                path: "/".to_string(),
                skip_regex: false,
            },
            files: Some(files),
            proxy: None,
            grpc: None,
            app: None,
            reply: Arc::clone(&server_reply),
            access: server_access.clone(),
            script: Vec::new(),
            rewrite_log: server.rewrite_log,
            extra: finish_extra(&server.extra),
        }]
    } else {
        let mut locations = Vec::new();
        for location in server.locations {
            require_app_cache_location(&location, caches)?;
            if location.pass.is_some() && location.grpc.is_some() {
                return Err(ConfigError::Invalid("grpc_pass вместе с proxy_pass".into()));
            }
            if location.extra.stub_status || location.extra.empty_gif {
                let which = if location.extra.empty_gif {
                    "empty_gif"
                } else {
                    "stub_status"
                };
                if location.pass.is_some() {
                    return Err(ConfigError::Invalid(format!("{which} вместе с proxy_pass")));
                }
                if location.grpc.is_some() {
                    return Err(ConfigError::Invalid(format!("{which} вместе с grpc_pass")));
                }
                if location.app.is_some() {
                    return Err(ConfigError::Invalid(format!(
                        "{which} вместе с приложением"
                    )));
                }
                locations.push(Location {
                    kind: location.kind,
                    files: None,
                    proxy: None,
                    grpc: None,
                    app: None,
                    reply: Arc::new(finish_reply(&location.reply, &location.body)),
                    access: finish_access(&location.access, zones)?,
                    script: location.script,
                    rewrite_log: location.rewrite_log,
                    extra: finish_extra(&location.extra),
                });
                continue;
            }
            if let Some(pass) = location.pass {
                // PROXY-05: `error_page` (and the root/alias it resolves
                // against) is compatible with proxy_pass. The upstream
                // response is served normally; the effective Files metadata
                // is used only when `proxy_intercept_errors on` matches an
                // error_page status. try_files still runs in precontent,
                // just like app locations (index remains static-only).
                let (proxy_root, proxy_alias) = if location.alias.is_some() {
                    (None, location.alias.clone())
                } else {
                    (location.root.clone().or_else(|| server.root.clone()), None)
                };
                let proxy_index = location.index.clone().or_else(|| server.index.clone());
                let proxy_error_page = location
                    .error_page
                    .clone()
                    .or_else(|| server.error_page.clone());
                let proxy_own = file_args(
                    &proxy_root,
                    &proxy_alias,
                    &proxy_index,
                    &location.try_files,
                    &proxy_error_page,
                );
                let proxy_files = if proxy_own.any() {
                    Some(build_files(&proxy_own, server_files.as_ref())?)
                } else {
                    server_files.clone()
                };
                let proxy = build_proxy(&location.kind, pass, &location.draft, upstreams, caches)?;
                locations.push(Location {
                    kind: location.kind,
                    files: proxy_files,
                    proxy: Some(proxy),
                    grpc: None,
                    app: None,
                    reply: Arc::new(finish_reply(&location.reply, &location.body)),
                    access: finish_access(&location.access, zones)?,
                    script: location.script,
                    rewrite_log: location.rewrite_log,
                    extra: finish_extra(&location.extra),
                });
                continue;
            }
            if let Some(parsed) = location.grpc {
                // grpc_intercept_errors использует ту же effective error_page
                // (включая root/alias), что и proxy_intercept_errors. Файлы
                // собираются как у прокси: собственные директивы location
                // поверх унаследованных server-овых.
                let (grpc_root, grpc_alias) = if location.alias.is_some() {
                    (None, location.alias.clone())
                } else {
                    (location.root.clone().or_else(|| server.root.clone()), None)
                };
                let grpc_index = location.index.clone().or_else(|| server.index.clone());
                let grpc_error_page = location
                    .error_page
                    .clone()
                    .or_else(|| server.error_page.clone());
                let grpc_own = file_args(
                    &grpc_root,
                    &grpc_alias,
                    &grpc_index,
                    &location.try_files,
                    &grpc_error_page,
                );
                let grpc_files = if grpc_own.any() {
                    Some(build_files(&grpc_own, server_files.as_ref())?)
                } else {
                    server_files.clone()
                };
                let grpc = build_grpc(parsed, &location.grpc_draft, upstreams)?;
                locations.push(Location {
                    kind: location.kind,
                    files: grpc_files,
                    proxy: None,
                    grpc: Some(grpc),
                    app: None,
                    reply: Arc::new(finish_reply(&location.reply, &location.body)),
                    access: finish_access(&location.access, zones)?,
                    script: location.script,
                    rewrite_log: location.rewrite_log,
                    extra: finish_extra(&location.extra),
                });
                continue;
            }
            if let Some(parsed) = location.app {
                // ROUTE-03: `root`/`alias`, `index`, `try_files` и `error_page`
                // совместимы с *_pass. Files остаётся метаданными для
                // $document_root/$request_filename, но try_files/index теперь
                // исполняются и до content-обработчика приложения.
                let (app_root, app_alias) = if location.alias.is_some() {
                    (None, location.alias.clone())
                } else {
                    (location.root.clone().or_else(|| server.root.clone()), None)
                };
                // `index` и `error_page` наследуются из server/http как в nginx.
                // try_files — только собственный, location-level (в nginx он
                // вообще не задаётся на server; не переносим его в приложение
                // из server-уровня, иначе типовой PATH_INFO location сломался бы).
                let app_index = location.index.clone().or_else(|| server.index.clone());
                let app_error_page = location
                    .error_page
                    .clone()
                    .or_else(|| server.error_page.clone());
                let app_own = file_args(
                    &app_root,
                    &app_alias,
                    &app_index,
                    &location.try_files,
                    &app_error_page,
                );
                let app_files = if app_own.any() {
                    Some(build_files(&app_own, server_files.as_ref())?)
                } else {
                    server_files.clone()
                };
                let app_docroot = app_root.clone().or_else(|| app_alias.clone());
                let app = build_app(parsed, &location.app_draft, upstreams, caches, app_docroot)?;
                locations.push(Location {
                    kind: location.kind,
                    files: app_files,
                    proxy: None,
                    grpc: None,
                    app: Some(app),
                    reply: Arc::new(finish_reply(&location.reply, &location.body)),
                    access: finish_access(&location.access, zones)?,
                    script: location.script,
                    rewrite_log: location.rewrite_log,
                    extra: finish_extra(&location.extra),
                });
                continue;
            }
            let (root, alias) = if location.alias.is_some() {
                (None, location.alias.clone())
            } else {
                (location.root.clone().or_else(|| server.root.clone()), None)
            };
            let files = files_of(
                &root,
                &alias,
                &location.index.clone().or_else(|| server.index.clone()),
                &location
                    .try_files
                    .clone()
                    .or_else(|| server.try_files.clone()),
                &location
                    .error_page
                    .clone()
                    .or_else(|| server.error_page.clone()),
                server_files.as_ref(),
            )?;
            let files =
                files.ok_or_else(|| ConfigError::Invalid("location без каталога".into()))?;
            let reply = Arc::new(seal_reply(
                finish_reply(&location.reply, &location.body),
                Some(&files),
                &location.kind,
            ));
            locations.push(Location {
                kind: location.kind,
                files: Some(files),
                proxy: None,
                grpc: None,
                app: None,
                reply,
                access: finish_access(&location.access, zones)?,
                script: location.script,
                rewrite_log: location.rewrite_log,
                extra: finish_extra(&location.extra),
            });
        }
        locations
    };
    let mut locations = locations;
    for location in &mut locations {
        seal_referer_server_names(&mut location.extra, &server.names)?;
    }
    let mut server_extra = finish_extra(&server.extra);
    seal_referer_server_names(&mut server_extra, &server.names)?;
    let mut script = server.script;
    if let Some(policy) = server_extra.secure_link.clone() {
        script.insert(0, crate::vars::Op::SetSecureLink(policy));
    }
    Ok(Site {
        names: server.names,
        default: server.default,
        locations,
        extra: server_extra,
        redirect: None,
        reply: server_reply,
        access: server_access,
        script,
        rewrite_log: server.rewrite_log,
    })
}

fn files_of(
    root: &Option<String>,
    alias: &Option<String>,
    index: &Option<Vec<String>>,
    try_files: &Option<Vec<String>>,
    error_page: &Option<BTreeMap<String, String>>,
    inherited: Option<&Files>,
) -> Result<Option<Files>, ConfigError> {
    let own = file_args(root, alias, index, try_files, error_page);
    if !own.any() {
        return Ok(inherited.cloned());
    }
    if root.is_none() && alias.is_none() {
        if let Some(parent) = inherited {
            return Ok(Some(build_files(&own, Some(parent))?));
        }
    }
    Ok(Some(build_files(&own, inherited)?))
}

struct ListenSpec {
    addr: SocketAddr,
    default_server: bool,
    ssl: bool,
    http2: bool,
    quic: bool,
    proxy_protocol: bool,
    backlog: Option<u32>,
    ipv6only: Option<bool>,
    reuseport: bool,
    rcvbuf: Option<usize>,
    sndbuf: Option<usize>,
    so_keepalive: Option<crate::config::KeepAlive>,
}

fn parse_listen(args: &[String], placed: &Placed) -> Result<ListenSpec, ConfigError> {
    let Some(spec) = args.first() else {
        return Err(placed.invalid("listen без адреса"));
    };
    let mut default_server = false;
    let mut ssl = false;
    let mut http2 = false;
    let mut quic = false;
    let mut proxy_protocol = false;
    let mut backlog = None;
    let mut ipv6only = None;
    let mut reuseport = false;
    let mut rcvbuf = None;
    let mut sndbuf = None;
    let mut so_keepalive = None;
    for flag in &args[1..] {
        match flag.as_str() {
            "default_server" => default_server = true,
            "ssl" => ssl = true,
            "http2" => http2 = true,
            "quic" => quic = true,
            "proxy_protocol" => proxy_protocol = true,
            "reuseport" => {
                if reuseport {
                    return Err(placed.invalid("listen: параметр reuseport повторяется"));
                }
                reuseport = true;
            }
            other if other.starts_with("rcvbuf=") => {
                if rcvbuf.is_some() {
                    return Err(placed.invalid("listen: параметр rcvbuf повторяется"));
                }
                rcvbuf = Some(parse_listen_size(
                    &other["rcvbuf=".len()..],
                    placed,
                    "rcvbuf",
                )?);
            }
            other if other.starts_with("sndbuf=") => {
                if sndbuf.is_some() {
                    return Err(placed.invalid("listen: параметр sndbuf повторяется"));
                }
                sndbuf = Some(parse_listen_size(
                    &other["sndbuf=".len()..],
                    placed,
                    "sndbuf",
                )?);
            }
            other if other.starts_with("so_keepalive=") => {
                if so_keepalive.is_some() {
                    return Err(placed.invalid("listen: параметр so_keepalive повторяется"));
                }
                so_keepalive = Some(parse_so_keepalive(&other["so_keepalive=".len()..], placed)?);
            }
            other if other.starts_with("backlog=") => {
                if backlog.is_some() {
                    return Err(placed.invalid("listen: параметр backlog повторяется"));
                }
                let text = &other["backlog=".len()..];
                let value: u32 = text
                    .parse()
                    .map_err(|_| placed.invalid(format!("listen: backlog {text}")))?;
                if value == 0 || value > 65535 {
                    return Err(placed.invalid(format!("listen: backlog {text}")));
                }
                backlog = Some(value);
            }
            other if other.starts_with("ipv6only=") => {
                if ipv6only.is_some() {
                    return Err(placed.invalid("listen: параметр ipv6only повторяется"));
                }
                ipv6only = Some(match &other["ipv6only=".len()..] {
                    "on" => true,
                    "off" => false,
                    value => {
                        return Err(placed.invalid(format!("listen: ipv6only {value}")));
                    }
                });
            }
            other => return Err(placed.invalid(format!("listen: параметр {other} не принимается"))),
        }
    }
    if proxy_protocol && (ssl || quic) {
        return Err(placed
            .invalid("listen proxy_protocol несовместим с ssl/quic/http3 (только plain HTTP)"));
    }
    let addr = parse_socket(spec).map_err(|err| placed.wrap(err))?;
    if ipv6only.is_some() && !addr.is_ipv6() {
        return Err(placed.invalid("listen: ipv6only только для IPv6"));
    }
    Ok(ListenSpec {
        addr,
        default_server,
        ssl,
        http2,
        quic,
        proxy_protocol,
        backlog,
        ipv6only,
        reuseport,
        rcvbuf,
        sndbuf,
        so_keepalive,
    })
}

fn parse_listen_size(text: &str, placed: &Placed, name: &str) -> Result<usize, ConfigError> {
    let value = parse_size(text).map_err(|_| placed.invalid(format!("listen: {name} {text}")))?;
    if value == 0 {
        return Err(placed.invalid(format!("listen: {name} {text}")));
    }
    usize::try_from(value).map_err(|_| placed.invalid(format!("listen: {name} {text}")))
}

fn parse_so_keepalive(
    text: &str,
    placed: &Placed,
) -> Result<crate::config::KeepAlive, ConfigError> {
    match text {
        "on" => Ok(crate::config::KeepAlive::On),
        "off" => Ok(crate::config::KeepAlive::Off),
        other => {
            let parts: Vec<&str> = other.split(':').collect();
            if parts.len() != 3 {
                return Err(placed.invalid(format!("listen: so_keepalive {text}")));
            }
            Ok(crate::config::KeepAlive::Timed {
                idle: parse_keepalive_part(parts[0], placed, true)?,
                interval: parse_keepalive_part(parts[1], placed, true)?,
                count: parse_keepalive_part(parts[2], placed, false)?,
            })
        }
    }
}

fn parse_keepalive_part(
    text: &str,
    placed: &Placed,
    time: bool,
) -> Result<Option<u32>, ConfigError> {
    if text.is_empty() {
        return Ok(None);
    }
    if time {
        let duration =
            parse_time(text).map_err(|_| placed.invalid(format!("listen: so_keepalive {text}")))?;
        let value = u32::try_from(duration.as_secs())
            .map_err(|_| placed.invalid(format!("listen: so_keepalive {text}")))?;
        if value == 0 {
            return Err(placed.invalid(format!("listen: so_keepalive {text}")));
        }
        Ok(Some(value))
    } else {
        let value: u32 = text
            .parse()
            .map_err(|_| placed.invalid(format!("listen: so_keepalive {text}")))?;
        if value == 0 {
            return Err(placed.invalid(format!("listen: so_keepalive {text}")));
        }
        Ok(Some(value))
    }
}

fn config_file(
    base: &Path,
    text: &str,
    placed: &Placed,
    name: &str,
) -> Result<PathBuf, ConfigError> {
    if text.is_empty() || text.bytes().any(|byte| byte == 0) {
        return Err(placed.invalid(format!("{name}: путь")));
    }
    let path = Path::new(text);
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(base.join(path))
    }
}

fn parse_protocols(args: &[String], placed: &Placed) -> Result<(bool, bool), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("ssl_protocols пуст"));
    }
    let mut tls12 = false;
    let mut tls13 = false;
    for arg in args {
        match arg.as_str() {
            "TLSv1.2" => tls12 = true,
            "TLSv1.3" => tls13 = true,
            "TLSv1" | "TLSv1.1" | "SSLv2" | "SSLv3" => {
                return Err(placed.invalid("TLS ниже 1.2 не принимается"));
            }
            _ => return Err(placed.invalid(format!("ssl_protocols: {arg}"))),
        }
    }
    if !tls12 && !tls13 {
        return Err(placed.invalid("ssl_protocols пуст"));
    }
    Ok((tls12, tls13))
}

const SSL_CIPHER_ALLOWLIST: &str = "ECDHE-ECDSA-AES128-GCM-SHA256, ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-AES128-GCM-SHA256, ECDHE-RSA-AES256-GCM-SHA384, ECDHE-RSA-CHACHA20-POLY1305";
const SSL_DHE_SHIM: [&str; 3] = [
    "DHE-RSA-AES128-GCM-SHA256",
    "DHE-RSA-AES256-GCM-SHA384",
    "DHE-RSA-CHACHA20-POLY1305",
];

fn parse_return(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<super::ReturnTo, ConfigError> {
    let (status, text, redirect) = match args {
        [code] => {
            let status = return_status(code, placed)?;
            if redirect_status(status) {
                return Err(placed.invalid("return: код и адрес"));
            }
            (status, String::new(), false)
        }
        [code, text] => {
            let status = return_status(code, placed)?;
            (status, text.clone(), redirect_status(status))
        }
        _ => return Err(placed.invalid("return: код и адрес")),
    };
    if !(200..600).contains(&status) {
        return Err(placed.invalid("return: код"));
    }
    if text
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid("return: перевод строки"));
    }
    let template = vars::parse_template(&text, true, known)
        .map_err(|err| placed.invalid(format!("return: {err}")))?;
    if redirect && !template.redirect_shape_ok() {
        return Err(placed.invalid("return: адрес"));
    }
    Ok(super::ReturnTo {
        status,
        text: template,
        body: !redirect,
    })
}

fn return_status(text: &str, placed: &Placed) -> Result<u16, ConfigError> {
    text.parse().map_err(|_| placed.invalid("return: код"))
}

fn redirect_status(status: u16) -> bool {
    matches!(status, 301 | 302 | 307 | 308)
}

/// `proxy_bind address[:port]` (без `off` и без параметров): литеральный
/// IPv4 либо IPv6 в квадратных скобках и необязательный порт 0..=65535,
/// либо шаблон с известными переменными. После раскрытия значение снова
/// разбирается теми же литеральными правилами.
fn parse_proxy_bind(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
    stream: bool,
) -> Result<crate::proxy::ProxyBindSpec, ConfigError> {
    if text.contains('$') {
        let template = if stream {
            vars::parse_stream_template(text, false, known)
        } else {
            vars::parse_template(text, false, known)
        }
        .map_err(|err| placed.invalid(format!("proxy_bind: {err}")))?;
        return Ok(crate::proxy::ProxyBindSpec::Variable(template));
    }
    Ok(crate::proxy::ProxyBindSpec::Literal(parse_literal_bind(
        "proxy_bind",
        text,
        placed,
    )?))
}

fn bind_transparent_flag(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<bool, ConfigError> {
    match args {
        [_] => Ok(false),
        [_, flag] if flag == "transparent" => Ok(true),
        [_, flag, ..] => Err(placed.invalid(format!(
            "{name}: параметр {flag} не поддерживается (notransparent, accept_filter, ipv6only, freebind не реализованы)"
        ))),
        _ => Err(placed.invalid(format!("{name}: адрес или off"))),
    }
}

/// Literal `address[:port]` shared by the static `*_bind` directives. The
/// directive name is used in diagnostics only.
fn parse_literal_bind(
    name: &str,
    text: &str,
    placed: &Placed,
) -> Result<crate::proxy::ProxyBind, ConfigError> {
    let invalid = || {
        placed.invalid(format!(
            "{name}: нужен литеральный IP с необязательным портом ({text})"
        ))
    };
    if text.contains('$') {
        return Err(placed.invalid(format!(
            "{name}: переменные не принимаются (динамический bind не поддерживается): {text}"
        )));
    }
    if let Some(rest) = text.strip_prefix('[') {
        let Some(end) = rest.find(']') else {
            return Err(invalid());
        };
        let (address, after) = (&rest[..end], &rest[end + 1..]);
        let ip: Ipv6Addr = address.parse().map_err(|_| invalid())?;
        let port = if after.is_empty() {
            0
        } else if let Some(port) = after.strip_prefix(':') {
            parse_bind_port(name, port, placed)?
        } else {
            return Err(invalid());
        };
        return Ok(crate::proxy::ProxyBind {
            ip: IpAddr::V6(ip),
            port,
        });
    }
    if let Some((address, port)) = text.rsplit_once(':') {
        if address.is_empty() || address.contains(':') {
            if text.parse::<Ipv6Addr>().is_ok() {
                return Err(placed.invalid(format!(
                    "{name}: IPv6-адрес указывается в квадратных скобках ({text})"
                )));
            }
            return Err(invalid());
        }
        let ip: Ipv4Addr = address.parse().map_err(|_| invalid())?;
        return Ok(crate::proxy::ProxyBind {
            ip: IpAddr::V4(ip),
            port: parse_bind_port(name, port, placed)?,
        });
    }
    let ip: Ipv4Addr = text.parse().map_err(|_| invalid())?;
    Ok(crate::proxy::ProxyBind {
        ip: IpAddr::V4(ip),
        port: 0,
    })
}

fn parse_bind_port(name: &str, text: &str, placed: &Placed) -> Result<u16, ConfigError> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(placed.invalid(format!("{name}: неверный порт ({text})")));
    }
    text.parse::<u16>()
        .map_err(|_| placed.invalid(format!("{name}: порт вне 0..65535 ({text})")))
}

fn server_names(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    let concrete: Vec<String> = args
        .iter()
        .filter(|name| name.as_str() != "_")
        .cloned()
        .collect();
    normalize_names(&concrete).map_err(|err| placed.wrap(err))
}

fn index_args(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("index пуст"));
    }
    Ok(args.to_vec())
}

fn merge_error_page(
    slot: &mut Option<BTreeMap<String, String>>,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if args.len() < 2 || args.iter().any(|arg| arg.starts_with('=')) {
        return Err(placed.invalid("error_page: коды и путь"));
    }
    let (uri, codes) = args.split_last().unwrap();
    let map = slot.get_or_insert_with(BTreeMap::new);
    for code in codes {
        if map.insert(code.clone(), uri.clone()).is_some() {
            return Err(placed.invalid(format!("error_page: код {code} повторяется")));
        }
    }
    Ok(())
}

fn reject(stmt: &Stmt) -> ConfigError {
    let (name, file, line) = match stmt {
        Stmt::Dir {
            name, file, line, ..
        }
        | Stmt::Block {
            name, file, line, ..
        } => (name.as_str(), file.as_str(), *line),
    };
    let message = if name == "if" {
        "if не принимается".to_string()
    } else if known_directive(name) {
        format!("директива {name} не в этом блоке")
    } else {
        format!("неизвестная директива {name}")
    };
    ConfigError::Invalid(format!("{file}:{line}: {message}"))
}

fn known_directive(name: &str) -> bool {
    matches!(
        name,
        "worker_shutdown_timeout"
            | "pid"
            | "worker_processes"
            | "worker_connections"
            | "events"
            | "http"
            | "server"
            | "location"
            | "upstream"
            | "keepalive"
            | "client_max_body_size"
            | "large_client_header_buffers"
            | "client_header_buffer_size"
            | "client_header_timeout"
            | "client_body_timeout"
            | "send_timeout"
            | "root"
            | "alias"
            | "index"
            | "try_files"
            | "error_page"
            | "types"
            | "default_type"
            | "listen"
            | "server_name"
            | "include"
            | "proxy_pass"
            | "grpc_pass"
            | "proxy_set_header"
            | "proxy_hide_header"
            | "proxy_connect_timeout"
            | "proxy_read_timeout"
            | "proxy_send_timeout"
            | "proxy_http_version"
            | "proxy_pass_trailers"
            | "proxy_next_upstream"
            | "proxy_cache_path"
            | "hash"
            | "ip_hash"
            | "least_conn"
            | "least_time"
            | "random"
            | "sticky"
            | "zone"
            | "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols"
            | "ssl_client_certificate"
            | "ssl_verify_client"
            | "return"
            | "set"
            | "rewrite"
            | "break"
            | "rewrite_log"
            | "map"
            | "geo"
            | "split_clients"
            | "if"
            | "acme_issuer"
            | "acme_certificate"
            | "acme_shared_zone"
            | "acme_dns_port"
            | "acme_dns_ttl"
            | "accept_terms_of_service"
            | "account_key"
            | "challenge"
            | "contact"
            | "state_path"
            | "uri"
            | "ssl_verify"
            | "external_account_key"
            | "profile"
            | "preferred_chain"
            | "common_name_in_csr"
            | "ssl_trusted_certificate"
    ) || is_proxy_directive(name)
        || is_grpc_directive(name)
        || is_app_directive(name)
        || is_server_core_directive(name)
        || is_reply_directive(name)
        || is_body_directive(name)
        || is_access_directive(name)
        || is_http2_directive(name)
        || is_http3_directive(name)
        || is_stream_directive(name)
        || is_mail_directive(name)
        || is_extra_directive(name)
        || matches!(
            name,
            "limit_conn_zone" | "limit_req_zone" | "limit_except" | "internal"
        )
}

fn check_duration(name: &str, value: Duration) -> Result<Duration, ConfigError> {
    if value < Duration::from_secs(MIN_TIMEOUT_SECS)
        || value > Duration::from_secs(MAX_TIMEOUT_SECS)
    {
        return Err(ConfigError::Invalid(format!(
            "{name} должен быть от {MIN_TIMEOUT_SECS} до {MAX_TIMEOUT_SECS} секунд"
        )));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::super::FileBase;
    use super::*;

    fn text_config(text: &str) -> Result<Config, ConfigError> {
        let stmts = parse_source(
            Path::new("test.conf"),
            text,
            Path::new("."),
            &mut HashSet::new(),
            0,
        )?;
        build(stmts, Path::new("."))
    }

    #[test]
    fn reads_stage_behavior_from_nginx_text() {
        let config = text_config(
            r#"
            worker_shutdown_timeout 30s;
            events { worker_connections 1024; }
            http {
                client_max_body_size 1m;
                large_client_header_buffers 4 8k;
                client_header_timeout 60s;
                send_timeout 60s;
                server {
                    listen 127.0.0.1:8080 default_server;
                    server_name App.Test;
                    root public;
                    index index.html;
                    error_page 404 /404.html;
                    location / { try_files $uri $uri/ =404; }
                    location = /exact { root exact; }
                    location ^~ /safe { alias safe; }
                    location ~ \.txt$ { root notes; }
                }
                server {
                    listen 127.0.0.1:8080;
                    server_name other.test;
                    root other;
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(config.listen, "127.0.0.1:8080".parse().unwrap());
        assert_eq!(config.max_connections, 1024);
        assert_eq!(config.worker_processes, 1);

        let workers = text_config(
            "worker_processes 2; events { worker_connections 8; } http { server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        assert_eq!(workers.worker_processes, 2);
        assert_eq!(workers.connection_limit(), 16);
        let auto =
            text_config("worker_processes auto; http { server { listen 127.0.0.1:9; root t; } }")
                .unwrap();
        assert!(auto.worker_processes >= 1);
        assert!(
            text_config("worker_processes 0; http { server { listen 127.0.0.1:9; root t; } }",)
                .is_err()
        );
        assert_eq!(config.max_header_bytes, 8192);
        assert_eq!(config.max_body_bytes, 1024 * 1024);
        assert_eq!(config.shutdown_timeout, Duration::from_secs(30));
        assert!(config.sites[0].default);
        assert_eq!(config.sites[0].names, vec!["app.test".to_string()]);
        assert!(matches!(
            config.sites[0].locations[1].kind,
            LocationKind::Exact(ref path) if path == "/exact"
        ));
        assert!(matches!(
            config.sites[0].locations[2].kind,
            LocationKind::Prefix {
                skip_regex: true,
                ..
            }
        ));
        assert!(matches!(
            &config.sites[0].locations[2].files.as_ref().unwrap().base,
            FileBase::Alias(_)
        ));
        assert!(matches!(
            config.sites[0].locations[3].kind,
            LocationKind::Regex {
                ignore_case: false,
                ..
            }
        ));
        assert_eq!(config.sites[1].names, vec!["other.test".to_string()]);
    }

    #[test]
    fn rejects_if_unknown_directive_and_backref() {
        let broken =
            text_config("http { server { if ($no_such_var) { return 200; } } }").unwrap_err();
        assert!(
            broken.to_string().contains("есть в nginx, у нас пока нет"),
            "{broken}"
        );
        let unknown = text_config(
            "http { server { listen 127.0.0.1:9; root t; location / { client_body_in_file_only on; } } }",
        )
        .unwrap_err();
        assert!(
            unknown
                .to_string()
                .contains("неизвестная директива client_body_in_file_only"),
            "{unknown}"
        );
        assert!(
            !unknown.to_string().contains("есть в nginx, у нас пока нет"),
            "{unknown}"
        );
        let missing = text_config("http { server { listen 127.0.0.1:9; root t; http3_hq on; } }")
            .unwrap_err()
            .to_string();
        assert!(missing.contains("http3_hq"), "{missing}");
        assert!(
            missing.contains("есть в nginx, у нас пока нет"),
            "{missing}"
        );
        assert!(missing.contains(':'), "{missing}");
        let backref =
            text_config("http { server { listen 127.0.0.1:9; root t; location ~ '(a)\\1' { } } }")
                .unwrap_err();
        assert!(backref.to_string().contains("обратная ссылка"), "{backref}");
    }

    #[test]
    fn otel_directives_parse_inherit_and_keep_local_overrides() {
        let config = text_config(
            r#"
            events {}
            http {
                otel_exporter {
                    endpoint 127.0.0.1:4317;
                    header X-Token token-value;
                    interval 30m30s;
                    batch_size 4;
                    batch_count 2;
                }
                otel_service_name svc;
                otel_resource_attr env prod;
                otel_resource_attr env stage;
                otel_resource_attr service.name wrong;
                otel_trace $otel_parent_sampled;
                otel_trace_context propagate;
                otel_span_name "$request_method $uri";
                otel_span_attr http.route "$uri";
                otel_span_attr http.route "$uri";
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location /a {
                        otel_trace on;
                        otel_trace_context inject;
                        otel_span_name custom;
                        otel_span_attr local.attr local;
                    }
                    location /b { }
                }
            }
            "#,
        )
        .unwrap();
        assert!(config.http_vars.otel.present);
        assert_eq!(config.http_vars.otel.service_name, "svc");
        assert_eq!(
            config.http_vars.otel.resource_attrs,
            vec![
                ("env".to_string(), "stage".to_string()),
                ("service.name".to_string(), "wrong".to_string()),
            ]
        );
        let exporter = config.http_vars.otel.exporter.as_ref().unwrap();
        assert_eq!(exporter.interval, Duration::from_secs(30 * 60 + 30));
        assert_eq!(exporter.batch_size, 4);
        assert_eq!(exporter.batch_count, 2);
        assert_eq!(
            exporter.headers,
            vec![("x-token".to_string(), "token-value".to_string())]
        );
        let a = &config.sites[0].locations[0].extra.trace;
        assert_eq!(a.trace.as_ref().and_then(|t| t.as_static()), Some("on"));
        assert_eq!(a.context, TraceContextMode::Inject);
        assert_eq!(
            a.span_name.as_ref().and_then(|t| t.as_static()),
            Some("custom")
        );
        assert_eq!(a.span_attrs.len(), 1);
        let b = &config.sites[0].locations[1].extra.trace;
        // Шаблон с переменной не является статическим литералом;
        // проверяем, что директива разобрана именно как $otel_parent_sampled.
        let b_trace = b.trace.as_ref().expect("otel_trace унаследован");
        assert!(b_trace.mentions("otel_parent_sampled"));
        assert_eq!(b.context, TraceContextMode::Propagate);
        assert_eq!(b.span_attrs.len(), 2);
    }

    #[test]
    fn otel_directives_reject_invalid_configs() {
        let bad = [
            "http { otel_exporter { } server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint host; } server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint http://127.0.0.1:4317/v1/traces; } server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint host:1; unknown x; } server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint host:1; } otel_exporter { endpoint host:2; } server { listen 127.0.0.1:9; root t; } }",
            "http { otel_trace on; server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint host:1; } otel_trace on; otel_trace off; server { listen 127.0.0.1:9; root t; } }",
            "http { otel_trace_context invalid; server { listen 127.0.0.1:9; root t; } }",
            "http { otel_service_name a; otel_service_name b; server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint host:1; } otel_span_name $request_uri; server { listen 127.0.0.1:9; root t; } }",
            "http { otel_exporter { endpoint host:1; } otel_span_name $otel_trace; server { listen 127.0.0.1:9; root t; } }",
            "http { otel_resource_attr a b; server { listen 127.0.0.1:9; root t; otel_resource_attr c d; } }",
            "http { otel_exporter { endpoint host:1; } server { listen 127.0.0.1:9; root t; location / { otel_span_attr http.cookie $http_cookie; } } }",
        ];
        for text in bad {
            assert!(text_config(text).is_err(), "должен быть отклонён: {text}");
        }
        let allowed = text_config(
            "events {} http { otel_exporter { endpoint host:4317; } server { listen 127.0.0.1:9; root t; otel_trace off; location / { otel_trace_context extract; } } }",
        )
        .unwrap();
        assert!(allowed.http_vars.otel.present);
    }

    #[test]
    fn rejects_include_cycle() {
        let dir = tempfile::tempdir().unwrap();
        let a = dir.path().join("a.conf");
        let b = dir.path().join("b.conf");
        std::fs::write(&a, "include b.conf;\n").unwrap();
        std::fs::write(&b, "include a.conf;\n").unwrap();
        let err = load(&a).unwrap_err();
        assert!(err.to_string().contains("зациклен"), "{err}");
    }

    #[test]
    fn stage6_defaults_and_rejections() {
        let config =
            text_config("events {} http { server { listen 127.0.0.1:9; root t; location / {} } }")
                .unwrap();
        let reply = &config.sites[0].locations[0].reply;
        assert!(!reply.gzip.on);
        assert_eq!(reply.gzip.level, 1);
        assert_eq!(reply.gzip.min_length, 20);
        assert_eq!(reply.gzip.http_version, 11);
        assert!(!reply.gzip.proxied_any);
        assert!(reply.keepalive_timeout == Duration::from_secs(75));
        assert_eq!(reply.keepalive_requests, 1000);

        let parsed = text_config(
            r#"
            events { worker_connections 8; }
            http {
                gzip on;
                gzip_comp_level 3;
                gzip_min_length 40;
                gzip_types text/plain;
                gzip_vary on;
                gzip_http_version 1.0;
                gzip_proxied any;
                gzip_disable msie;
                gzip_static on;
                max_ranges 1;
                limit_rate 1k;
                limit_rate_after 2k;
                keepalive_timeout 0;
                keepalive_requests 4;
                add_header X-Http from-http;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    add_header X-Srv from-srv;
                    location / { add_header X-Loc from-loc; }
                    location /both {
                        add_header_inherit merge;
                        add_header X-Loc from-loc;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let replaced = &parsed.sites[0].locations[0].reply;
        assert!(replaced.gzip.on);
        assert_eq!(replaced.gzip.level, 3);
        assert_eq!(replaced.gzip.min_length, 40);
        assert!(replaced.gzip.types.iter().any(|item| item == "text/html"));
        assert!(replaced.gzip.types.iter().any(|item| item == "text/plain"));
        assert!(replaced.gzip.vary);
        assert_eq!(replaced.gzip.http_version, 10);
        assert!(replaced.gzip.proxied_any);
        assert_eq!(replaced.gzip.disable.len(), 1);
        assert!(matches!(replaced.gzip_static, super::super::GzipStatic::On));
        assert_eq!(replaced.max_ranges, 1);
        assert_eq!(replaced.limit_rate, 1024);
        assert_eq!(replaced.limit_rate_after, 2048);
        assert!(replaced.keepalive_timeout.is_zero());
        assert_eq!(replaced.keepalive_requests, 4);
        assert_eq!(replaced.headers.len(), 1);
        assert_eq!(replaced.headers[0].name, "X-Loc");
        let merged = &parsed.sites[0].locations[1].reply;
        assert_eq!(merged.headers.len(), 2);

        let level =
            text_config("http { server { listen 127.0.0.1:9; root t; gzip_comp_level 0; } }")
                .unwrap_err();
        assert!(level.to_string().contains("gzip_comp_level"), "{level}");
        let proxied =
            text_config("http { server { listen 127.0.0.1:9; root t; gzip_proxied expired; } }")
                .unwrap_err();
        assert!(
            proxied.to_string().contains("есть в nginx, у нас пока нет"),
            "{proxied}"
        );
        let variable =
            text_config("http { server { listen 127.0.0.1:9; root t; add_header X-A $uri; } }");
        assert!(variable.is_ok(), "{variable:?}");
        let unknown_var = text_config(
            "http { server { listen 127.0.0.1:9; root t; add_header X-A $no_such_var; } }",
        )
        .unwrap_err();
        assert!(
            unknown_var.to_string().contains("ещё не принимается"),
            "{unknown_var}"
        );
        let newline = text_config(
            "http { server { listen 127.0.0.1:9; root t; add_header X-A \"a\\r\\nb\"; } }",
        )
        .unwrap_err();
        assert!(newline.to_string().contains("перевод строки"), "{newline}");
        let timeout =
            text_config("http { keepalive_timeout 601s; server { listen 127.0.0.1:9; root t; } }")
                .unwrap_err();
        assert!(
            timeout.to_string().contains("keepalive_timeout"),
            "{timeout}"
        );
        let backref =
            text_config("http { gzip_disable '(a)\\1'; server { listen 127.0.0.1:9; root t; } }")
                .unwrap_err();
        assert!(backref.to_string().contains("обратная ссылка"), "{backref}");
    }

    fn header_pairs(reply: &Reply) -> Vec<(String, String)> {
        reply
            .headers
            .iter()
            .map(|header| {
                (
                    header.name.clone(),
                    header.value.as_static().unwrap_or("<var>").to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn add_header_inherit_modes_follow_nginx_merge_order() {
        let config = text_config(
            r#"
            events {}
            http {
                add_header X-Http http;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    add_header X-Srv srv;
                    location /default/ {}
                    location /own/ { add_header X-Loc loc; }
                    location /merge/ {
                        add_header_inherit merge;
                        add_header X-Loc loc;
                        add_header X-Loc2 loc2;
                    }
                    location /merge-none/ { add_header_inherit merge; }
                    location /off/ { add_header_inherit off; }
                    location /off-own/ {
                        add_header_inherit off;
                        add_header X-Loc loc;
                    }
                    location /on/ {
                        add_header_inherit on;
                        add_header X-Loc loc;
                    }
                    location /on-none/ { add_header_inherit on; }
                }
            }
            "#,
        )
        .unwrap();
        let named = |name: &str| {
            let location = config.sites[0]
                .locations
                .iter()
                .find(|location| {
                    matches!(&location.kind, super::super::LocationKind::Prefix { path, .. } if path == name)
                })
                .unwrap();
            header_pairs(&location.reply)
        };
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
        assert_eq!(named("/default/"), vec![pair("X-Srv", "srv")]);
        assert_eq!(named("/own/"), vec![pair("X-Loc", "loc")]);
        // nginx добавляет родительские заголовки в конец массива текущего
        // уровня: собственные первыми, затем унаследованные (стабильный порядок).
        assert_eq!(
            named("/merge/"),
            vec![
                pair("X-Loc", "loc"),
                pair("X-Loc2", "loc2"),
                pair("X-Srv", "srv"),
            ]
        );
        assert_eq!(named("/merge-none/"), vec![pair("X-Srv", "srv")]);
        assert!(named("/off/").is_empty());
        assert_eq!(named("/off-own/"), vec![pair("X-Loc", "loc")]);
        assert_eq!(named("/on/"), vec![pair("X-Loc", "loc")]);
        assert_eq!(named("/on-none/"), vec![pair("X-Srv", "srv")]);
    }

    #[test]
    fn add_trailer_and_proxy_pass_trailers_are_accepted() {
        let config = text_config(
            r#"
            events {}
            http {
                add_trailer X-Http http;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    add_trailer X-Srv srv;
                    location /own/ { add_trailer X-Loc loc always; }
                    location /merge/ {
                        add_trailer_inherit merge;
                        add_trailer X-Loc loc;
                    }
                    location /proxy/ {
                        proxy_pass http://127.0.0.1:9;
                        proxy_pass_trailers on;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let site = &config.sites[0];
        let named = |path: &str| {
            site.locations
                .iter()
                .find(|location| {
                    matches!(&location.kind, super::super::LocationKind::Prefix { path: item, .. } if item == path)
                })
                .unwrap()
        };
        assert_eq!(named("/own/").reply.trailers[0].name, "X-Loc");
        assert!(named("/own/").reply.trailers[0].always);
        let merged: Vec<_> = named("/merge/")
            .reply
            .trailers
            .iter()
            .map(|item| item.name.as_str())
            .collect();
        assert_eq!(merged, ["X-Loc", "X-Srv"]);
        assert!(named("/proxy/").proxy.as_ref().unwrap().pass_trailers);
        let err = text_config(
            "events {} http { server { listen 127.0.0.1:9; root t; add_trailer \"Bad Name\" x; } }",
        )
        .unwrap_err();
        assert!(err.to_string().contains("add_trailer"), "{err}");
    }

    #[test]
    fn add_header_inherit_mode_is_itself_inherited() {
        let config = text_config(
            r#"
            events {}
            http {
                add_header_inherit merge;
                add_header X-Http http;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    add_header X-Srv srv;
                    location /a/ {}
                    location /b/ { add_header X-B b; }
                    location /c/ {
                        add_header_inherit on;
                        add_header X-C c;
                    }
                    location /d/ { add_header_inherit off; }
                    location /e/ {
                        add_header_inherit off;
                        add_header X-E e;
                    }
                    location /f/ {
                        add_header_inherit merge;
                        add_header X-F f;
                    }
                    location /g/ { add_header_inherit on; }
                }
            }
            "#,
        )
        .unwrap();
        let named = |name: &str| {
            let location = config.sites[0]
                .locations
                .iter()
                .find(|location| {
                    matches!(&location.kind, super::super::LocationKind::Prefix { path, .. } if path == name)
                })
                .unwrap();
            header_pairs(&location.reply)
        };
        let pair = |name: &str, value: &str| (name.to_string(), value.to_string());
        assert_eq!(
            named("/a/"),
            vec![pair("X-Srv", "srv"), pair("X-Http", "http")]
        );
        assert_eq!(
            named("/b/"),
            vec![
                pair("X-B", "b"),
                pair("X-Srv", "srv"),
                pair("X-Http", "http"),
            ]
        );
        assert_eq!(named("/c/"), vec![pair("X-C", "c")]);
        assert!(named("/d/").is_empty());
        assert_eq!(named("/e/"), vec![pair("X-E", "e")]);
        assert_eq!(
            named("/f/"),
            vec![
                pair("X-F", "f"),
                pair("X-Srv", "srv"),
                pair("X-Http", "http"),
            ]
        );
        assert_eq!(
            named("/g/"),
            vec![pair("X-Srv", "srv"), pair("X-Http", "http")]
        );
    }

    #[test]
    fn add_header_inherit_rejects_duplicates_invalid_values_and_contexts() {
        let base = "http { server { listen 127.0.0.1:9; root t; location / {";
        for directive in [
            "add_header_inherit on; add_header_inherit merge;",
            "add_header_inherit merge; add_header_inherit off;",
        ] {
            let error = text_config(&format!("{base} {directive} }} }} }}"))
                .unwrap_err()
                .to_string();
            assert!(error.contains("add_header_inherit повторяется"), "{error}");
        }
        for (directive, needle) in [
            ("add_header_inherit;", "один аргумент"),
            ("add_header_inherit replace;", "add_header_inherit"),
            ("add_header_inherit merge on;", "один аргумент"),
            ("add_header_inherit On;", "add_header_inherit"),
        ] {
            let error = text_config(&format!("{base} {directive} }} }} }}"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(needle), "{directive} -> {error}");
        }
        assert!(text_config("events { add_header_inherit on; }").is_err());
        assert!(text_config(
            "http { server { listen 127.0.0.1:9; root t; location / { if ($uri) { add_header_inherit on; } } } }"
        )
        .is_err());
        // Значение можно переопределить на дочернем уровне сколько угодно раз.
        assert!(text_config(
            "http { add_header_inherit merge; server { listen 127.0.0.1:9; root t; add_header_inherit on; location / { add_header_inherit merge; } } }"
        )
        .is_ok());
    }

    #[test]
    fn sub_filter_parser_collects_pairs_variables_and_inherited_options() {
        let config = text_config(
            r#"
            events {}
            http {
                sub_filter PARENT_R $host;
                sub_filter ONCE_P $uri;
                sub_filter_once off;
                sub_filter_last_modified on;
                sub_filter_types text/plain application/json;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location /inherit/ {}
                    location /own/ {
                        sub_filter A one;
                        sub_filter B two;
                        sub_filter_once on;
                        sub_filter_last_modified off;
                        sub_filter_types text/css;
                    }
                    location /vars/ {
                        sub_filter $arg_search $arg_replace;
                        sub_filter_once off;
                    }
                    location /types/ {
                        sub_filter_types text/css;
                        sub_filter_types application/json text/css;
                        sub_filter_types *;
                        sub_filter_types text/xml;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let body = |name: &str| {
            config.sites[0]
                .locations
                .iter()
                .find(|location| {
                    matches!(&location.kind, super::super::LocationKind::Prefix { path, .. } if path == name)
                })
                .unwrap()
                .reply
                .body
                .clone()
        };
        let inherited = body("/inherit/");
        let searches: Vec<&str> = inherited
            .sub_filters
            .iter()
            .map(|pair| pair.search.as_static().unwrap())
            .collect();
        assert_eq!(searches, vec!["parent_r", "once_p"]);
        assert!(!inherited.sub_once);
        assert!(inherited.sub_last_modified);
        assert!(inherited.sub_types.iter().any(|item| item == "text/plain"));
        assert!(inherited
            .sub_types
            .iter()
            .any(|item| item == "application/json"));
        assert!(inherited.sub_types.iter().any(|item| item == "text/html"));

        let own = body("/own/");
        let searches: Vec<&str> = own
            .sub_filters
            .iter()
            .map(|pair| pair.search.as_static().unwrap())
            .collect();
        assert_eq!(searches, vec!["a", "b"]);
        assert!(own.sub_once);
        assert!(!own.sub_last_modified);
        assert_eq!(own.sub_types, vec!["text/css", "text/html"]);

        let vars = body("/vars/");
        assert_eq!(vars.sub_filters.len(), 1);
        assert!(vars.sub_filters[0].search.as_static().is_none());
        assert!(vars.sub_filters[0].replacement.as_static().is_none());

        assert_eq!(
            body("/types/").sub_types,
            vec!["*".to_string(), "text/html".to_string()]
        );
        let defaults = text_config(
            "http { server { listen 127.0.0.1:9; root t; location / { sub_filter a b; } } }",
        )
        .unwrap();
        let plain = &defaults.sites[0].locations[0].reply.body;
        assert!(plain.sub_once);
        assert!(!plain.sub_last_modified);
        assert_eq!(plain.sub_types, vec!["text/html".to_string()]);
        assert_eq!(plain.sub_filters.len(), 1);
    }

    #[test]
    fn sub_filter_parser_rejects_duplicates_bad_values_and_too_many_pairs() {
        let base = "http { server { listen 127.0.0.1:9; root t; location / {";
        for (directive, needle) in [
            ("sub_filter_once on; sub_filter_once off;", "повторяется"),
            (
                "sub_filter_last_modified on; sub_filter_last_modified off;",
                "повторяется",
            ),
            ("sub_filter_once maybe;", "on или off"),
            ("sub_filter_last_modified maybe;", "on или off"),
            ("sub_filter only_one_argument;", "строка и замена"),
            ("sub_filter \"\" replacement;", "пустая строка"),
            ("sub_filter a $nope;", "$nope"),
            ("sub_filter $nope replacement;", "$nope"),
        ] {
            let error = text_config(&format!("{base} {directive} }} }} }}"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(needle), "{directive} -> {error}");
        }
        assert!(text_config("events { sub_filter a b; }").is_err());
        assert!(text_config(
            "http { server { listen 127.0.0.1:9; root t; location / { if ($uri) { sub_filter a b; } } } }"
        )
        .is_err());
        let mut pairs = String::new();
        for index in 0..255 {
            pairs.push_str(&format!("sub_filter p{index} r{index};\n"));
        }
        assert!(text_config(&format!("{base}\n{pairs} }} }} }}")).is_ok());
        pairs.push_str("sub_filter one_too_many r;\n");
        let error = text_config(&format!("{base}\n{pairs} }} }} }}"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("255"), "{error}");
    }

    #[test]
    fn ssi_addition_types_and_value_length_inherit_override_accumulate_and_default() {
        let config = text_config(
            r#"
            events {}
            http {
                ssi_types text/plain application/json;
                addition_types text/plain;
                ssi_value_length 1k;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location /inherit/ {}
                    location /own/ {
                        ssi_types text/css;
                        addition_types application/json text/css;
                        ssi_value_length 17;
                    }
                    location /accum/ {
                        ssi_types text/xml;
                        ssi_types application/json text/xml;
                        addition_types text/xml;
                        addition_types application/rss text/xml;
                    }
                    location /wild/ {
                        ssi_types text/css;
                        ssi_types *;
                        ssi_types text/xml;
                        addition_types *;
                        addition_types application/json;
                    }
                    location /mixed/ {
                        ssi_types text/css * text/xml;
                        addition_types text/plain *;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let body = |name: &str| {
            config.sites[0]
                .locations
                .iter()
                .find(|location| {
                    matches!(&location.kind, super::super::LocationKind::Prefix { path, .. } if path == name)
                })
                .unwrap()
                .reply
                .body
                .clone()
        };
        let inherited = body("/inherit/");
        assert_eq!(
            inherited.ssi_types,
            vec!["text/plain", "application/json", "text/html"]
        );
        assert_eq!(inherited.addition_types, vec!["text/plain", "text/html"]);
        assert_eq!(inherited.ssi_value_length, 1024);

        let own = body("/own/");
        assert_eq!(own.ssi_types, vec!["text/css", "text/html"]);
        assert_eq!(
            own.addition_types,
            vec!["application/json", "text/css", "text/html"]
        );
        assert_eq!(own.ssi_value_length, 17);

        let accum = body("/accum/");
        assert_eq!(
            accum.ssi_types,
            vec!["text/xml", "application/json", "text/html"]
        );
        assert_eq!(
            accum.addition_types,
            vec!["text/xml", "application/rss", "text/html"]
        );
        assert_eq!(accum.ssi_value_length, 1024);

        let wild = body("/wild/");
        assert_eq!(wild.ssi_types, vec!["*", "text/html"]);
        assert_eq!(wild.addition_types, vec!["*", "text/html"]);

        let mixed = body("/mixed/");
        assert_eq!(mixed.ssi_types, vec!["*", "text/html"]);
        assert_eq!(mixed.addition_types, vec!["*", "text/html"]);

        let defaults =
            text_config("http { server { listen 127.0.0.1:9; root t; location / {} } }").unwrap();
        let plain = &defaults.sites[0].locations[0].reply.body;
        assert_eq!(plain.ssi_types, vec!["text/html"]);
        assert_eq!(plain.addition_types, vec!["text/html"]);
        assert_eq!(
            plain.ssi_value_length,
            super::super::model::DEFAULT_SSI_VALUE_LENGTH
        );
        // Документация модуля печатает 256, но ngx_http_ssi_merge_loc_conf
        // передаёт 255; парсер принимает значение длиной ровно value_len.
        assert_eq!(plain.ssi_value_length, 255);
    }

    #[test]
    fn ssi_addition_parser_rejects_bad_types_lengths_duplicates_and_contexts() {
        let base = "http { server { listen 127.0.0.1:9; root t; location / {";
        for (directive, needle) in [
            ("ssi_types;", "ssi_types"),
            ("addition_types;", "addition_types"),
            ("ssi_types \"bad type\";", "ssi_types"),
            ("addition_types text/plain,text/html;", "addition_types"),
            ("ssi_value_length;", "один аргумент"),
            ("ssi_value_length 1 2;", "один аргумент"),
            ("ssi_value_length nope;", "не размер"),
            ("ssi_value_length -1;", "не размер"),
            ("ssi_value_length 1g;", "не размер"),
            ("ssi_value_length 1.5k;", "не размер"),
            (
                "ssi_value_length 10; ssi_value_length 20;",
                "ssi_value_length повторяется",
            ),
            (
                "ssi_value_length 10; ssi_value_length 10;",
                "ssi_value_length повторяется",
            ),
        ] {
            let error = text_config(&format!("{base} {directive} }} }} }}"))
                .unwrap_err()
                .to_string();
            assert!(error.contains(needle), "{directive} -> {error}");
        }
        for directive in [
            "ssi_types text/plain;",
            "addition_types text/plain;",
            "ssi_value_length 10;",
        ] {
            assert!(
                text_config(&format!("events {{ {directive} }}")).is_err(),
                "{directive} must be rejected in events"
            );
            assert!(
                text_config(&format!(
                    "http {{ server {{ listen 127.0.0.1:9; root t; location / {{ if ($uri) {{ {directive} }} }} }} }}"
                ))
                .is_err(),
                "{directive} must be rejected in if"
            );
        }
        for (text, expected) in [
            ("0", 0usize),
            ("7", 7),
            ("2k", 2048),
            ("3M", 3 * 1024 * 1024),
            ("16K", 16 * 1024),
        ] {
            let config = text_config(&format!(
                "http {{ ssi_value_length {text}; server {{ listen 127.0.0.1:9; root t; location / {{}} }} }}"
            ))
            .unwrap();
            assert_eq!(
                config.sites[0].locations[0].reply.body.ssi_value_length, expected,
                "{text}"
            );
        }
        // Скаляр наследуется и переопределяется на дочерних уровнях.
        let config = text_config(
            "http { ssi_value_length 10; server { listen 127.0.0.1:9; root t; ssi_value_length 20; location / { ssi_value_length 30; } } }",
        )
        .unwrap();
        assert_eq!(config.sites[0].locations[0].reply.body.ssi_value_length, 30);
    }

    #[tokio::test]
    async fn loaded_conf_serves_index() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "FROMCONF").unwrap();
        let root = dir.path().display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                "events {{ worker_connections 64; }} http {{ server {{ listen 127.0.0.1:0; root {root}; location / {{ }} }} }}"
            ),
        )
        .unwrap();
        let config = load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        use tokio::io::AsyncWriteExt;
        client
            .write_all(b"GET / HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let buf = tokio::time::timeout(
            Duration::from_secs(2),
            crate::http::read_response(&mut client),
        )
        .await
        .unwrap()
        .unwrap();
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("FROMCONF"), "{text}");
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[test]
    fn stage7_rejects_unfinished_directives_and_keeps_zones_small() {
        let unix = text_config("http { server { listen 127.0.0.1:9; root t; allow unix:; } }")
            .unwrap_err();
        assert!(
            unix.to_string().contains("есть в nginx, у нас пока нет"),
            "{unix}"
        );
        let protocol = text_config(
            "http { server { listen 127.0.0.1:9; root t; real_ip_header proxy_protocol; } }",
        )
        .unwrap();
        assert_eq!(
            protocol.sites[0].access.real_ip.header,
            RealHeader::ProxyProtocol
        );
        let delay = text_config(
            "http { limit_req_zone $binary_remote_addr zone=one:1m rate=1r/s; server { listen 127.0.0.1:9; root t; limit_req zone=one delay=8; } }",
        )
        .unwrap();
        assert_eq!(delay.sites[0].access.req[0].delay, 8);
        assert!(!delay.sites[0].access.req[0].nodelay);
        let keyed = text_config(
            "http { limit_conn_zone $uri zone=one:1m; server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        assert!(keyed.zones.conn("one").is_some());
        let zero = text_config(
            "http { limit_conn_zone $remote_addr zone=one:0; server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap_err();
        assert!(zero.to_string().contains("размер zone 0"), "{zero}");
        let except = text_config(
            "http { server { listen 127.0.0.1:9; root t; limit_except GET { deny all; } } }",
        )
        .unwrap_err();
        assert!(except.to_string().contains("не в этом блоке"), "{except}");
        let realm =
            text_config("http { server { listen 127.0.0.1:9; root t; auth_basic \"a\\r\\nb\"; } }")
                .unwrap_err();
        assert!(realm.to_string().contains("перевод строки"), "{realm}");

        let dir = tempfile::tempdir().unwrap();
        let users = dir.path().join("users");
        std::fs::write(&users, "alice:{SSHA}secretvalue\n").unwrap();
        let path = users.display().to_string().replace('\\', "/");
        let hashed = text_config(&format!(
            "http {{ server {{ listen 127.0.0.1:9; root t; auth_basic site; auth_basic_user_file \"{path}\"; }} }}"
        ))
        .unwrap_err();
        let message = hashed.to_string();
        assert!(message.contains("{SSHA}"), "{message}");
        assert!(!message.contains("secretvalue"), "{message}");

        let config = text_config(
            "http { limit_conn_zone $binary_remote_addr zone=big:1g; deny all; server { listen 127.0.0.1:9; root t; location /open { allow all; } location / {} } }",
        )
        .unwrap();
        let zone = config.zones.conn("big").unwrap();
        assert_eq!(zone.declared(), 1024 * 1024 * 1024);
        let open = config.sites[0]
            .locations
            .iter()
            .find(|item| matches!(&item.kind, LocationKind::Prefix { path, .. } if path == "/open"))
            .unwrap();
        assert!(open.access.rules[0].allow);
        let closed = config.sites[0]
            .locations
            .iter()
            .find(|item| matches!(&item.kind, LocationKind::Prefix { path, .. } if path == "/"))
            .unwrap();
        assert!(!closed.access.rules[0].allow);
        assert!(closed
            .access
            .rules
            .iter()
            .any(|rule| matches!(rule.target, crate::access::Target::All)));
    }

    #[test]
    fn limit_req_options_validate_duplicate_contexts_and_inheritance() {
        let zone = "limit_req_zone $remote_addr zone=one:1m rate=1r/s;";
        let parse = |inside: &str| {
            text_config(&format!(
                "http {{ {zone} server {{ listen 127.0.0.1:9; root t; {inside} }} }}"
            ))
        };
        let parsed = parse("limit_req zone=one burst=8 delay=3;").unwrap();
        let request = &parsed.sites[0].access.req[0];
        assert_eq!(request.burst, 8);
        assert_eq!(request.delay, 3);
        assert!(!request.nodelay);
        assert!(!parsed.sites[0].access.req_dry_run);
        // delay=0 — это обычное поведение nginx: задерживаются все
        // избыточные запросы; nodelay остаётся отдельным флагом.
        let zero = parse("limit_req zone=one delay=0;").unwrap();
        assert_eq!(zero.sites[0].access.req[0].delay, 0);
        assert!(!zero.sites[0].access.req[0].nodelay);
        // Максимум u32 принимается, выход за диапазон — ошибка.
        assert!(parse("limit_req zone=one delay=4294967295;").is_ok());
        for bad in [
            "limit_req zone=one delay=4294967296;",
            "limit_req zone=one delay=-1;",
            "limit_req zone=one delay=x;",
            "limit_req zone=one delay=;",
            "limit_req zone=one delay=1s;",
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(err.contains("delay"), "{bad}: {err}");
        }
        for bad in [
            "limit_req zone=one nodelay delay=3;",
            "limit_req zone=one delay=0 nodelay;",
            "limit_req zone=one delay=3 nodelay burst=2;",
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(err.contains("несовместимы"), "{bad}: {err}");
        }

        for level in ["info", "notice", "warn", "error"] {
            let parsed =
                parse(&format!("limit_req_log_level {level}; limit_req zone=one;")).unwrap();
            assert_eq!(
                parsed.sites[0].access.req_log_level,
                match level {
                    "info" => access::LogLevel::Info,
                    "notice" => access::LogLevel::Notice,
                    "warn" => access::LogLevel::Warn,
                    _ => access::LogLevel::Error,
                }
            );
        }
        for bad in ["debug", "crit", "alert", "emerg", "verbose"] {
            let err = parse(&format!("limit_req_log_level {bad}; limit_req zone=one;"))
                .unwrap_err()
                .to_string();
            assert!(err.contains("info, notice, warn"), "{bad}: {err}");
        }
        let conn = text_config(
            "http { limit_conn_zone $binary_remote_addr zone=c:1m; limit_conn_log_level warn; server { listen 127.0.0.1:9; root t; location / { limit_conn c 1; } } }",
        )
        .unwrap();
        assert_eq!(
            conn.sites[0].locations[0].access.conn_log_level,
            access::LogLevel::Warn
        );

        // Контексты http/server/location и наследование с локальным
        // override; одинаковые директивы на разных уровнях — не duplicate.
        let inherited = text_config(
            "http { limit_req_zone $remote_addr zone=one:1m rate=1r/s; limit_req_dry_run on; limit_req_log_level warn; limit_conn_zone $binary_remote_addr zone=c:1m; limit_conn_dry_run on; limit_conn_log_level notice; server { listen 127.0.0.1:9; root t; location /a { limit_req zone=one; limit_conn c 1; } location /b { limit_req_dry_run off; limit_req_log_level info; limit_conn_dry_run off; limit_conn_log_level error; limit_req zone=one; limit_conn c 1; } } }",
        )
        .unwrap();
        let server = &inherited.sites[0].access;
        assert!(server.req_dry_run);
        assert_eq!(server.req_log_level, access::LogLevel::Warn);
        assert!(server.conn_dry_run);
        assert_eq!(server.conn_log_level, access::LogLevel::Notice);
        let inherited_a = &inherited.sites[0].locations[0].access;
        assert!(inherited_a.req_dry_run);
        assert_eq!(inherited_a.req_log_level, access::LogLevel::Warn);
        assert!(inherited_a.conn_dry_run);
        assert_eq!(inherited_a.conn_log_level, access::LogLevel::Notice);
        let overridden = &inherited.sites[0].locations[1].access;
        assert!(!overridden.req_dry_run);
        assert_eq!(overridden.req_log_level, access::LogLevel::Info);
        assert!(!overridden.conn_dry_run);
        assert_eq!(overridden.conn_log_level, access::LogLevel::Error);

        let at_server = text_config(
            "http { limit_req_zone $remote_addr zone=one:1m rate=1r/s; server { listen 127.0.0.1:9; root t; limit_req_dry_run on; limit_req_log_level notice; location / { limit_req zone=one; } } }",
        )
        .unwrap();
        assert!(at_server.sites[0].access.req_dry_run);
        assert_eq!(
            at_server.sites[0].access.req_log_level,
            access::LogLevel::Notice
        );
        assert!(at_server.sites[0].locations[0].access.req_dry_run);
        let at_location = text_config(
            "http { limit_req_zone $remote_addr zone=one:1m rate=1r/s; server { listen 127.0.0.1:9; root t; location / { limit_req_dry_run on; limit_req_log_level warn; limit_req zone=one; } } }",
        )
        .unwrap();
        assert!(!at_location.sites[0].access.req_dry_run);
        assert_eq!(
            at_location.sites[0].access.req_log_level,
            access::LogLevel::Error
        );
        assert!(at_location.sites[0].locations[0].access.req_dry_run);
        assert_eq!(
            at_location.sites[0].locations[0].access.req_log_level,
            access::LogLevel::Warn
        );

        // Булев синтаксис и duplicate в пределах одного уровня.
        for bad in [
            "limit_req_dry_run maybe;",
            "limit_req_dry_run;",
            "limit_req_dry_run on off;",
            "limit_req_log_level;",
            "limit_req_log_level warn error;",
            "limit_req_dry_run on; limit_req_dry_run off;",
            "limit_req_log_level warn; limit_req_log_level error;",
            "limit_conn_dry_run on; limit_conn_dry_run off;",
            "limit_conn_log_level warn; limit_conn_log_level error;",
        ] {
            let err = parse(bad).unwrap_err().to_string();
            assert!(
                err.contains("повторяется") || err.contains("on или off") || err.contains("нужен"),
                "{bad}: {err}"
            );
        }
        let duplicate_location = text_config(
            "http { limit_req_zone $remote_addr zone=one:1m rate=1r/s; server { listen 127.0.0.1:9; root t; location / { limit_req zone=one; limit_req_dry_run on; limit_req_dry_run off; } } }",
        )
        .unwrap_err()
        .to_string();
        assert!(
            duplicate_location.contains("повторяется"),
            "{duplicate_location}"
        );
        let duplicate_server = text_config(
            "http { limit_req_zone $remote_addr zone=one:1m rate=1r/s; server { listen 127.0.0.1:9; root t; limit_req_dry_run on; limit_req_dry_run off; location / { limit_req zone=one; } } }",
        )
        .unwrap_err()
        .to_string();
        assert!(
            duplicate_server.contains("повторяется"),
            "{duplicate_server}"
        );
    }

    #[test]
    fn stage8_rejects_paths_files_and_unknown_names() {
        let cases = [
            (
                "http { server { listen 127.0.0.1:9; return 200 $no_such_var; } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; root $uri; } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate $host; ssl_certificate_key k; } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9; if ($no_such_var = x) { return 200 x; } } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; location / { if ($uri = /) { root /elsewhere; } } } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; location / { if ($uri = /) { proxy_pass http://127.0.0.1:9; } } } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { image_filter_buffer 8k; server { listen 127.0.0.1:9; root t; } }",
                "неизвестная директива",
            ),
            (
                "http { map_hash_bucket_size 64; server { listen 127.0.0.1:9; root t; } }",
                "неизвестная директива",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; location / { rewrite (a)\\1 /x break; } } }",
                "обратная ссылка",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass http://$host; } } }",
                "переменные в proxy_pass",
            ),
        ];
        for (text, needle) in cases {
            let err = text_config(text).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }
    }

    #[tokio::test]
    async fn stage8_variables_stay_data_and_inside_the_root() {
        let dir = tempfile::tempdir().unwrap();
        let jail = dir.path().join("jail");
        let elsewhere = dir.path().join("elsewhere");
        let side_a = dir.path().join("side-a");
        let side_b = dir.path().join("side-b");
        std::fs::create_dir_all(jail.join("b")).unwrap();
        std::fs::create_dir_all(jail.join("if-b")).unwrap();
        std::fs::create_dir_all(&elsewhere).unwrap();
        std::fs::create_dir_all(&side_a).unwrap();
        std::fs::create_dir_all(&side_b).unwrap();
        std::fs::write(jail.join("index.html"), "INDEX").unwrap();
        std::fs::write(jail.join("b").join("only.txt"), "ONLYB").unwrap();
        std::fs::write(jail.join("a-mark.txt"), "ONLYA").unwrap();
        std::fs::write(jail.join("if-b").join("mark.txt"), "NEIGHBOR").unwrap();
        std::fs::write(elsewhere.join("index.html"), "ELSE").unwrap();
        std::fs::write(side_a.join("only.txt"), "ONLYA").unwrap();
        std::fs::write(side_b.join("only.txt"), "ONLYB").unwrap();
        std::fs::write(dir.path().join("secret.txt"), "SECRET").unwrap();
        let root = jail.display().to_string().replace('\\', "/");
        let alias_a = side_a.display().to_string().replace('\\', "/");
        let alias_b = side_b.display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 32; }}
                http {{
                    absolute_redirect off;
                    geo $remote_addr $place {{
                        default out;
                        10.9.8.7 in;
                    }}
                    map $uri $mapped {{
                        hostnames;
                        volatile;
                        default miss;
                        /map hit;
                        ~^/map/ regex;
                    }}
                    split_clients $arg_k $bucket {{
                        100% only;
                    }}
                    split_clients $arg_k $half {{
                        50% one;
                        * two;
                    }}
                    server {{
                        listen 127.0.0.1:0;
                        rewrite_log on;
                        set_real_ip_from 127.0.0.1;
                        real_ip_header X-Forwarded-For;
                        root {root};
                        set $greet hello;
                        location /echo {{ return 200 $http_x_inject; }}
                        location /hi {{ return 200 ${{greet}}; }}
                        location /map {{ return 200 $mapped; }}
                        location /geo {{ return 200 $place; }}
                        location /ab {{ return 200 $bucket; }}
                        location /half {{ return 200 $half; }}
                        location /who {{ add_header X-Uri $uri always; return 200 ok; }}
                        location /hdr {{
                            set $bad "ok\r\nX-Evil: pwn";
                            add_header X-A $bad;
                            return 200 hdr-ok;
                        }}
                        location /badredir {{
                            set $to "http://ok\r\nX-Evil: yes";
                            return 302 $to;
                        }}
                        location /a {{
                            alias {alias_a};
                            rewrite ^/a/evil/(.*)$ /$1 break;
                            rewrite ^/a/abs$ /secret.txt break;
                            rewrite ^/a/jump$ /b/only.txt break;
                        }}
                        location /b {{
                            alias {alias_b};
                        }}
                        location /if-a {{
                            if ($uri = /if-a) {{ return 200 from-if; }}
                        }}
                        location /if-b {{ }}
                        location /old {{ rewrite ^/old$ /b/only.txt redirect; }}
                        location /perm {{ rewrite ^/perm$ /gone permanent; }}
                        location /stop {{
                            rewrite ^/stop$ /b/only.txt break;
                            rewrite ^ /a-mark.txt last;
                        }}
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = load(&conf).unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });

        let injected = ask(addr, "GET /echo HTTP/1.1\r\nHost: t\r\nConnection: close\r\nX-Inject: server { root /elsewhere\r\n\r\n").await;
        assert!(injected.contains("200"), "{injected}");
        assert!(injected.contains("server {"), "{injected}");
        assert!(injected.contains("root /elsewhere"), "{injected}");
        assert!(!injected.contains("ELSE"), "{injected}");

        let home = ask(
            addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(home.contains("200"), "{home}");
        assert!(home.contains("INDEX"), "{home}");
        assert!(!home.contains("ELSE"), "{home}");
        assert!(!home.contains("SECRET"), "{home}");

        let greet = ask(
            addr,
            "GET /hi HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(greet.contains("hello"), "{greet}");
        let mapped = ask(
            addr,
            "GET /map HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(mapped.contains("hit"), "{mapped}");
        let mapped_re = ask(
            addr,
            "GET /map/extra HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(mapped_re.contains("regex"), "{mapped_re}");
        let geo_in = ask(addr, "GET /geo HTTP/1.1\r\nHost: t\r\nConnection: close\r\nX-Forwarded-For: 10.9.8.7\r\n\r\n").await;
        assert!(geo_in.contains("200"), "{geo_in}");
        assert_eq!(body_of(&geo_in), "in", "{geo_in}");
        let geo_out = ask(
            addr,
            "GET /geo HTTP/1.1\r\nHost: t\r\nConnection: close\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n",
        )
        .await;
        assert_eq!(body_of(&geo_out), "out", "{geo_out}");
        let bucket = ask(
            addr,
            "GET /ab?k=alpha HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bucket.contains("only"), "{bucket}");
        let half_a = ask(
            addr,
            "GET /half?k=same HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let half_b = ask(
            addr,
            "GET /half?k=same HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let body_a = body_of(&half_a);
        let body_b = body_of(&half_b);
        assert_eq!(body_a, body_b, "{half_a} vs {half_b}");
        assert!(body_a == "one" || body_a == "two", "{half_a}");

        let who = ask(
            addr,
            "GET /who HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(who.to_ascii_lowercase().contains("x-uri: /who"), "{who}");
        let hdr = ask(
            addr,
            "GET /hdr HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(hdr.contains("200"), "{hdr}");
        assert!(hdr.contains("hdr-ok"), "{hdr}");
        assert!(!hdr.to_ascii_lowercase().contains("x-evil"), "{hdr}");
        assert!(!hdr.to_ascii_lowercase().contains("x-a:"), "{hdr}");
        let bad = ask(
            addr,
            "GET /badredir HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(bad.contains("400"), "{bad}");
        assert!(!bad.to_ascii_lowercase().contains("x-evil"), "{bad}");

        let dots = ask(
            addr,
            "GET /a/evil/%2e%2e/secret.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(dots.contains("400") || dots.contains("404"), "{dots}");
        assert!(!dots.contains("SECRET"), "{dots}");
        let dotdot = ask(
            addr,
            "GET /a/evil/../../secret.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(dotdot.contains("400") || dotdot.contains("404"), "{dotdot}");
        assert!(!dotdot.contains("SECRET"), "{dotdot}");
        let absolute = ask(
            addr,
            "GET /a/abs HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(!absolute.contains("SECRET"), "{absolute}");
        assert!(
            absolute.contains("404") || absolute.contains("400"),
            "{absolute}"
        );
        let jumped = ask(
            addr,
            "GET /a/jump HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(!jumped.contains("ONLYB"), "{jumped}");
        let own = ask(
            addr,
            "GET /a/only.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(own.contains("ONLYA"), "{own}");
        let neighbor = ask(
            addr,
            "GET /b/only.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(neighbor.contains("200"), "{neighbor}");
        assert!(neighbor.contains("ONLYB"), "{neighbor}");

        let from_if = ask(
            addr,
            "GET /if-a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(from_if.contains("from-if"), "{from_if}");
        let other = ask(
            addr,
            "GET /if-b/mark.txt HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(other.contains("NEIGHBOR"), "{other}");
        assert!(!other.contains("from-if"), "{other}");

        let redirected = ask(
            addr,
            "GET /old HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(redirected.contains("302"), "{redirected}");
        assert!(
            redirected
                .to_ascii_lowercase()
                .contains("location: /b/only.txt"),
            "{redirected}"
        );
        let permanent = ask(
            addr,
            "GET /perm HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(permanent.contains("301"), "{permanent}");
        let stopped = ask(
            addr,
            "GET /stop HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(stopped.contains("ONLYB"), "{stopped}");
        assert!(!stopped.contains("ONLYA"), "{stopped}");

        shutdown.cancel();
        serve.await.unwrap();
    }

    #[test]
    fn stage9_http2_defaults_inherit_and_rejections() {
        let off = text_config("http { server { listen 127.0.0.1:9; root t; } }").unwrap();
        assert!(!off.http2.on);
        assert_eq!(off.http2.max_concurrent_streams, 128);
        assert_eq!(off.http2.max_header_size, 16 * 1024);
        assert_eq!(off.http2.max_field_size, 4 * 1024);
        assert_eq!(off.http2.max_requests, 1000);
        assert_eq!(off.http2.chunk_size, 8 * 1024);
        assert_eq!(off.http2.idle_timeout, Duration::from_secs(180));
        assert_eq!(off.http2.recv_timeout, Duration::from_secs(30));

        let on = text_config(
            "http { http2 on; http2_max_concurrent_streams 10; server { listen 127.0.0.1:9; root t; http2_max_concurrent_streams 2; http2_push off; http2_push_preload off; http2_max_concurrent_pushes 0; } }",
        )
        .unwrap();
        assert!(on.http2.on);
        assert_eq!(on.http2.max_concurrent_streams, 2);

        let flagged = text_config("http { server { listen 127.0.0.1:9 http2; root t; } }").unwrap();
        assert!(flagged.http2.on);

        let cases = [
            (
                "http { server { listen 127.0.0.1:9 http2; root a; } server { listen 127.0.0.1:9; root b; } }",
                "различается",
            ),
            (
                "http { server { listen 127.0.0.1:9 http2; http2 off; root t; } }",
                "по-разному",
            ),
            (
                "http { server { listen 127.0.0.1:9 quic; root t; } }",
                "quic без сертификата",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl proxy_protocol; root t; } }",
                "несовместим",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_max_concurrent_streams 0; } }",
                "http2_max_concurrent_streams",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_max_concurrent_streams 65536; } }",
                "http2_max_concurrent_streams",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_max_header_size 512; } }",
                "http2_max_header_size",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_max_header_size 2m; } }",
                "http2_max_header_size",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_idle_timeout 0; } }",
                "http2_idle_timeout",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_recv_timeout 601s; } }",
                "http2_recv_timeout",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_push /app.js; } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_push_preload on; } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_max_concurrent_pushes 8; } }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_body_preread_size 16k; } }",
                "неизвестная директива",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_recv_buffer_size 256k; } }",
                "неизвестная директива",
            ),
        ];
        for (text, needle) in cases {
            let err = text_config(text).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn http_listen_proxy_protocol_accepts_plain_and_rejects_conflicts() {
        let one = text_config(
            "http { server { listen 127.0.0.1:9 proxy_protocol; root t; add_header X-P \"$proxy_protocol_addr:$proxy_protocol_port:$proxy_protocol_server_addr:$proxy_protocol_server_port\"; set_real_ip_from 127.0.0.1; real_ip_header proxy_protocol; } }",
        )
        .unwrap();
        assert!(one.proxy_protocol);
        assert_eq!(
            one.sites[0].access.real_ip.header,
            RealHeader::ProxyProtocol
        );
        assert!(one.others.is_empty());

        let pair = text_config(
            "http { server { listen 127.0.0.1:9 proxy_protocol; root t; } server { listen 127.0.0.1:10; root t; } }",
        )
        .unwrap();
        assert!(pair.proxy_protocol);
        assert_eq!(pair.others.len(), 1);
        assert!(!pair.others[0].proxy_protocol);
        assert_eq!(pair.others[0].listen.port(), 10);

        let reversed = text_config(
            "http { server { listen 127.0.0.1:9; root t; } server { listen 127.0.0.1:10 proxy_protocol; root t; } }",
        )
        .unwrap();
        assert!(!reversed.proxy_protocol);
        assert!(reversed.others[0].proxy_protocol);

        let same = text_config(
            "http { server { listen 127.0.0.1:9 proxy_protocol; root t; } server { listen 127.0.0.1:9 proxy_protocol; root t; } }",
        )
        .unwrap();
        assert!(same.proxy_protocol);
        assert!(same.others.is_empty());

        let cases = [
            (
                "http { server { listen 127.0.0.1:9 ssl proxy_protocol; root t; } }",
                "несовместим",
            ),
            (
                "http { server { listen 127.0.0.1:9 quic proxy_protocol; root t; } }",
                "несовместим",
            ),
            (
                "http { server { listen 127.0.0.1:9 proxy_protocol; root t; } server { listen 127.0.0.1:9; root t; } }",
                "различается",
            ),
            (
                "http { server { listen 127.0.0.1:9; listen 127.0.0.1:9 proxy_protocol; root t; } }",
                "по-разному",
            ),
            (
                "http { server { listen 127.0.0.1:9 proxy_protocol bogus; root t; } }",
                "не принимается",
            ),
            (
                "http { server { listen unix:/tmp/p.sock proxy_protocol; root t; } }",
                "адрес сокета",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; proxy_protocol on; } }",
                "есть в nginx, у нас пока нет",
            ),
        ];
        for (text, needle) in cases {
            let err = text_config(text).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }
    }

    fn body_of(response: &str) -> &str {
        response.split("\r\n\r\n").nth(1).unwrap_or("")
    }

    async fn ask(addr: std::net::SocketAddr, request: &str) -> String {
        use tokio::io::AsyncWriteExt;
        let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
        client.write_all(request.as_bytes()).await.unwrap();
        let buf = tokio::time::timeout(
            Duration::from_secs(2),
            crate::http::read_response(&mut client),
        )
        .await
        .expect("ответ не пришёл")
        .unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[test]
    fn stage10_rejects_unfinished_cache_and_records_zone_size() {
        let cases = [
            "http { proxy_cache_path c keys_zone=one:1m purger=on; server { listen 127.0.0.1:9; location / { proxy_pass http://127.0.0.1:1; } } }",
            "http { server { listen 127.0.0.1:9; location / { proxy_cache_purge on; proxy_pass http://127.0.0.1:1; } } }",
            "http { server { listen 127.0.0.1:9; location / { proxy_store on; proxy_pass http://127.0.0.1:1; } } }",
            "http { server { listen 127.0.0.1:9; location / { proxy_store_access user:rw; proxy_pass http://127.0.0.1:1; } } }",
            "http { server { listen 127.0.0.1:9; location / { proxy_cache_use_stale busy_lock; proxy_pass http://127.0.0.1:1; } } }",
            "http { server { listen 127.0.0.1:9; location / { proxy_cache_key $scheme$upstream_addr; proxy_pass http://127.0.0.1:1; } } }",
        ];
        for text in cases {
            let err = text_config(text).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains("есть в nginx, у нас пока нет")
                    || message.contains("ещё не принимается"),
                "{text} -> {err}"
            );
        }
        let config = text_config(
            "http { proxy_cache_path c keys_zone=big:1g max_size=2m inactive=1m levels=1:2 use_temp_path=off; server { listen 127.0.0.1:9; location / { proxy_cache big; proxy_pass http://127.0.0.1:1; } } }",
        )
        .unwrap();
        let zone = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .cache
            .as_ref()
            .unwrap();
        assert_eq!(zone.declared, 1024 * 1024 * 1024);
    }

    fn parse_loader_policy(extra: &str) -> Result<(usize, Duration, Duration), ConfigError> {
        let text = format!(
            "http {{ proxy_cache_path c keys_zone=one:1m {extra}; server {{ listen 127.0.0.1:9; location / {{ proxy_cache one; proxy_pass http://127.0.0.1:1; }} }} }}"
        );
        let config = text_config(&text)?;
        let zone = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .expect("proxy location")
            .cache
            .as_ref()
            .expect("cache zone");
        Ok((zone.loader_files, zone.loader_sleep, zone.loader_threshold))
    }

    #[test]
    fn cache_path_loader_policy_defaults_and_valid_values() {
        assert_eq!(
            parse_loader_policy("").unwrap(),
            (100, Duration::from_millis(50), Duration::from_millis(200)),
            "без параметров действуют nginx defaults"
        );
        assert_eq!(
            parse_loader_policy("loader_files=7 loader_sleep=125ms loader_threshold=3s").unwrap(),
            (7, Duration::from_millis(125), Duration::from_secs(3))
        );
        assert_eq!(
            parse_loader_policy("loader_files=0 loader_sleep=0 loader_threshold=0ms").unwrap(),
            (0, Duration::ZERO, Duration::ZERO),
            "нулевые значения допустимы"
        );
        assert_eq!(
            parse_loader_policy(&format!("loader_files={}", usize::MAX)).unwrap(),
            (
                usize::MAX,
                Duration::from_millis(50),
                Duration::from_millis(200)
            ),
            "граница usize принимается"
        );

        let time_units = [
            ("0", Duration::ZERO),
            ("1", Duration::from_secs(1)),
            ("2ms", Duration::from_millis(2)),
            ("3s", Duration::from_secs(3)),
            ("4m", Duration::from_secs(4 * 60)),
            ("5h", Duration::from_secs(5 * 3600)),
            ("6d", Duration::from_secs(6 * 86_400)),
            ("7w", Duration::from_secs(7 * 86_400 * 7)),
            ("8M", Duration::from_secs(8 * 86_400 * 30)),
            ("9y", Duration::from_secs(9 * 86_400 * 365)),
        ];
        for (value, expected) in time_units {
            assert_eq!(
                parse_loader_policy(&format!("loader_sleep={value}")).unwrap(),
                (100, expected, Duration::from_millis(200)),
                "loader_sleep={value}"
            );
            assert_eq!(
                parse_loader_policy(&format!("loader_threshold={value}")).unwrap(),
                (100, Duration::from_millis(50), expected),
                "loader_threshold={value}"
            );
        }
    }

    #[test]
    fn cache_path_loader_policy_is_inherited_by_locations() {
        let config = text_config(
            r#"
            http {
                proxy_cache_path c keys_zone=one:1m loader_files=11 loader_sleep=2m loader_threshold=1h;
                server {
                    listen 127.0.0.1:9;
                    proxy_cache one;
                    location /inherit { proxy_pass http://127.0.0.1:1; }
                    location /off {
                        proxy_cache off;
                        proxy_pass http://127.0.0.1:1;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let inherited = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .cache
            .as_ref()
            .expect("location /inherit должен унаследовать зону");
        assert_eq!(
            (
                inherited.loader_files,
                inherited.loader_sleep,
                inherited.loader_threshold
            ),
            (11, Duration::from_secs(2 * 60), Duration::from_secs(3600))
        );
        let off = config.sites[0].locations[1].proxy.as_ref().unwrap();
        assert!(off.cache.is_none(), "proxy_cache off отключает зону");
    }

    #[test]
    fn cache_path_loader_policy_rejects_invalid_duplicate_and_overflow() {
        for value in ["", "-1", "+1", "1k", "1s", "1.0", "0x10", "1_000"] {
            let err = parse_loader_policy(&format!("loader_files={value}")).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains("loader_files"),
                "loader_files={value}: {message}"
            );
        }
        let too_big_for_u64 = "18446744073709551616";
        let too_big_for_usize = format!("{}", (usize::MAX as u128) + 1);
        for value in [too_big_for_u64, too_big_for_usize.as_str()] {
            let err = parse_loader_policy(&format!("loader_files={value}")).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains("loader_files"),
                "loader_files={value}: {message}"
            );
        }

        for name in ["loader_sleep", "loader_threshold"] {
            for value in [
                "",
                "-1",
                "abc",
                "1x",
                "1.5s",
                "1msx",
                "18446744073709551616s",
                "18446744073709551615y",
                "18446744073709551615M",
            ] {
                let err = parse_loader_policy(&format!("{name}={value}")).unwrap_err();
                let message = err.to_string();
                assert!(message.contains(name), "{name}={value}: {message}");
            }
        }

        for (name, first, second) in [
            ("loader_files", "1", "2"),
            ("loader_sleep", "1ms", "2ms"),
            ("loader_threshold", "1s", "2s"),
        ] {
            let err = parse_loader_policy(&format!("{name}={first} {name}={second}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(name), "{name}: {err}");
            assert!(err.contains("повторяется"), "{name}: {err}");
        }
    }

    fn parse_cache_policy_zone(extra: &str) -> Result<Arc<CacheZone>, ConfigError> {
        let text = format!(
            "http {{ proxy_cache_path c keys_zone=one:1m {extra}; server {{ listen 127.0.0.1:9; location / {{ proxy_cache one; proxy_pass http://127.0.0.1:1; }} }} }}"
        );
        let config = text_config(&text)?;
        Ok(config.sites[0].locations[0]
            .proxy
            .as_ref()
            .expect("proxy location")
            .cache
            .as_ref()
            .expect("cache zone")
            .clone())
    }

    fn parse_manager_policy(extra: &str) -> Result<(usize, Duration, Duration, u64), ConfigError> {
        let zone = parse_cache_policy_zone(extra)?;
        Ok((
            zone.manager_files,
            zone.manager_sleep,
            zone.manager_threshold,
            zone.min_free_bytes,
        ))
    }

    #[test]
    fn cache_path_manager_policy_defaults_and_valid_values() {
        assert_eq!(
            parse_manager_policy("").unwrap(),
            (
                100,
                Duration::from_millis(50),
                Duration::from_millis(200),
                0
            ),
            "без параметров действуют nginx defaults"
        );
        assert_eq!(
            parse_manager_policy(
                "manager_files=7 manager_sleep=125ms manager_threshold=3s min_free=2m"
            )
            .unwrap(),
            (
                7,
                Duration::from_millis(125),
                Duration::from_secs(3),
                2 * 1024 * 1024
            )
        );
        assert_eq!(
            parse_manager_policy(
                "manager_files=0 manager_sleep=0 manager_threshold=0ms min_free=0"
            )
            .unwrap(),
            (0, Duration::ZERO, Duration::ZERO, 0),
            "нулевые значения допустимы"
        );
        assert_eq!(
            parse_manager_policy(&format!("manager_files={}", usize::MAX)).unwrap(),
            (
                usize::MAX,
                Duration::from_millis(50),
                Duration::from_millis(200),
                0
            ),
            "граница usize принимается"
        );
        assert_eq!(
            parse_manager_policy(&format!("min_free={}", u64::MAX)).unwrap(),
            (
                100,
                Duration::from_millis(50),
                Duration::from_millis(200),
                u64::MAX
            ),
            "граница u64 принимается"
        );

        let size_units = [
            ("0", 0u64),
            ("1", 1),
            ("4096", 4096),
            ("2k", 2 * 1024),
            ("3K", 3 * 1024),
            ("4m", 4 * 1024 * 1024),
            ("5M", 5 * 1024 * 1024),
            ("6g", 6 * 1024 * 1024 * 1024),
            ("7G", 7 * 1024 * 1024 * 1024),
        ];
        for (value, expected) in size_units {
            assert_eq!(
                parse_manager_policy(&format!("min_free={value}")).unwrap(),
                (
                    100,
                    Duration::from_millis(50),
                    Duration::from_millis(200),
                    expected
                ),
                "min_free={value}"
            );
        }

        let time_units = [
            ("0", Duration::ZERO),
            ("1", Duration::from_secs(1)),
            ("2ms", Duration::from_millis(2)),
            ("3s", Duration::from_secs(3)),
            ("4m", Duration::from_secs(4 * 60)),
            ("5h", Duration::from_secs(5 * 3600)),
            ("6d", Duration::from_secs(6 * 86_400)),
            ("7w", Duration::from_secs(7 * 86_400 * 7)),
            ("8M", Duration::from_secs(8 * 86_400 * 30)),
            ("9y", Duration::from_secs(9 * 86_400 * 365)),
        ];
        for (value, expected) in time_units {
            assert_eq!(
                parse_manager_policy(&format!("manager_sleep={value}")).unwrap(),
                (100, expected, Duration::from_millis(200), 0),
                "manager_sleep={value}"
            );
            assert_eq!(
                parse_manager_policy(&format!("manager_threshold={value}")).unwrap(),
                (100, Duration::from_millis(50), expected, 0),
                "manager_threshold={value}"
            );
        }
    }

    #[test]
    fn cache_path_manager_policy_is_inherited_by_locations() {
        let config = text_config(
            r#"
            http {
                proxy_cache_path c keys_zone=one:1m manager_files=11 manager_sleep=2m manager_threshold=1h min_free=3g;
                server {
                    listen 127.0.0.1:9;
                    proxy_cache one;
                    location /inherit { proxy_pass http://127.0.0.1:1; }
                    location /off {
                        proxy_cache off;
                        proxy_pass http://127.0.0.1:1;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let inherited = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .cache
            .as_ref()
            .expect("location /inherit должен унаследовать зону");
        assert_eq!(
            (
                inherited.manager_files,
                inherited.manager_sleep,
                inherited.manager_threshold,
                inherited.min_free_bytes
            ),
            (
                11,
                Duration::from_secs(2 * 60),
                Duration::from_secs(3600),
                3 * 1024 * 1024 * 1024
            )
        );
        let off = config.sites[0].locations[1].proxy.as_ref().unwrap();
        assert!(off.cache.is_none(), "proxy_cache off отключает зону");
    }

    #[test]
    fn cache_path_manager_policy_rejects_invalid_duplicate_and_overflow() {
        for value in ["", "-1", "+1", "1k", "1s", "1.0", "0x10", "1_000"] {
            let err = parse_manager_policy(&format!("manager_files={value}")).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains("manager_files"),
                "manager_files={value}: {message}"
            );
        }
        let too_big_for_u64 = "18446744073709551616";
        let too_big_for_usize = format!("{}", (usize::MAX as u128) + 1);
        for value in [too_big_for_u64, too_big_for_usize.as_str()] {
            let err = parse_manager_policy(&format!("manager_files={value}")).unwrap_err();
            let message = err.to_string();
            assert!(
                message.contains("manager_files"),
                "manager_files={value}: {message}"
            );
        }

        for name in ["manager_sleep", "manager_threshold"] {
            for value in [
                "",
                "-1",
                "abc",
                "1x",
                "1.5s",
                "1msx",
                "18446744073709551616s",
                "18446744073709551615y",
                "18446744073709551615M",
            ] {
                let err = parse_manager_policy(&format!("{name}={value}")).unwrap_err();
                let message = err.to_string();
                assert!(message.contains(name), "{name}={value}: {message}");
            }
        }

        for value in [
            "",
            "-1",
            "+1",
            "+1g",
            "abc",
            "1t",
            "1.5m",
            "1m,",
            "0x10",
            "1_000",
            "18446744073709551616",
            "18446744073709551615g",
            "17179869184g",
        ] {
            let err = parse_manager_policy(&format!("min_free={value}")).unwrap_err();
            let message = err.to_string();
            assert!(message.contains("min_free"), "min_free={value}: {message}");
        }

        for (name, first, second) in [
            ("manager_files", "1", "2"),
            ("manager_sleep", "1ms", "2ms"),
            ("manager_threshold", "1s", "2s"),
            ("min_free", "1k", "2k"),
        ] {
            let err = parse_manager_policy(&format!("{name}={first} {name}={second}"))
                .unwrap_err()
                .to_string();
            assert!(err.contains(name), "{name}: {err}");
            assert!(err.contains("повторяется"), "{name}: {err}");
        }
    }

    #[test]
    fn cache_path_inactive_defaults_to_600s_and_keeps_explicit_values() {
        assert_eq!(
            parse_cache_policy_zone("").unwrap().inactive,
            Some(Duration::from_secs(600)),
            "nginx default inactive=600s, а не None"
        );
        assert_eq!(
            parse_cache_policy_zone("inactive=1m").unwrap().inactive,
            Some(Duration::from_secs(60)),
            "явный inactive сохраняется"
        );
        assert_eq!(
            parse_cache_policy_zone("inactive=2s manager_files=1")
                .unwrap()
                .inactive,
            Some(Duration::from_secs(2)),
            "явный inactive не зависит от manager-параметров"
        );
        let err = parse_cache_policy_zone("inactive=0")
            .unwrap_err()
            .to_string();
        assert!(err.contains("inactive"), "inactive=0: {err}");
        let err = parse_cache_policy_zone("inactive=1s inactive=2s")
            .unwrap_err()
            .to_string();
        assert!(err.contains("inactive"), "{err}");
        assert!(err.contains("повторяется"), "{err}");
    }

    /// MIME-таблица location по префиксу пути.
    fn types_at<'a>(config: &'a Config, site: usize, prefix: &str) -> &'a ContentTypes {
        let location = config.sites[site]
            .locations
            .iter()
            .find(|location| {
                matches!(&location.kind, LocationKind::Prefix { path, .. } if path == prefix)
            })
            .unwrap_or_else(|| panic!("нет location {prefix}"));
        &location.reply.types
    }

    #[test]
    fn default_builtin_content_types_stay_unchanged() {
        let config =
            text_config("events {} http { server { listen 127.0.0.1:9; root t; } }").unwrap();
        let types = &config.sites[0].locations[0].reply.types;
        for (name, expected) in [
            ("index.html", "text/html; charset=utf-8"),
            ("index.htm", "text/html; charset=utf-8"),
            ("site.css", "text/css; charset=utf-8"),
            ("app.js", "text/javascript; charset=utf-8"),
            ("notes.txt", "text/plain; charset=utf-8"),
            ("data.json", "application/json"),
            ("image.svg", "image/svg+xml"),
            ("image.png", "image/png"),
            ("photo.jpg", "image/jpeg"),
            ("photo.jpeg", "image/jpeg"),
            ("anim.gif", "image/gif"),
            ("doc.xml", "text/xml"),
            ("style.xsl", "text/xml"),
            ("photo.webp", "image/webp"),
            ("font.woff2", "application/octet-stream"),
            ("archive.tar.gz", "application/octet-stream"),
            ("README", "application/octet-stream"),
        ] {
            assert_eq!(types.for_path(Path::new(name)), expected, "{name}");
        }
        assert_eq!(types.default_type, None);
        // У `Reply::default()` (файлы, собранные в тестах без конфига) таблица та же.
        let bare = Reply::default();
        assert_eq!(
            bare.types.for_path(Path::new("index.html")),
            "text/html; charset=utf-8"
        );
        assert_eq!(
            bare.types.for_path(Path::new("unknown.xyz")),
            "application/octet-stream"
        );
    }

    #[test]
    fn types_block_adds_extensions_and_default_type() {
        let config = text_config(
            r#"
            events {}
            http {
                types {
                    # комментарий
                    text/html html htm;
                    application/javascript js mjs;
                    application/json json;
                    font/woff2 woff2;
                    application/x-custom custom CUSTOM;

                    text/x-html2 HTM;
                }
                default_type text/plain;
                server { listen 127.0.0.1:9; root t; }
            }
            "#,
        )
        .unwrap();
        let types = &config.sites[0].locations[0].reply.types;
        assert_eq!(types.for_path(Path::new("index.html")), "text/html");
        assert_eq!(types.for_path(Path::new("INDEX.HTML")), "text/html");
        // Более поздняя запись того же расширения (без учёта регистра) побеждает.
        assert_eq!(types.for_path(Path::new("page.htm")), "text/x-html2");
        assert_eq!(
            types.for_path(Path::new("app.mjs")),
            "application/javascript"
        );
        assert_eq!(types.for_path(Path::new("font.woff2")), "font/woff2");
        assert_eq!(
            types.for_path(Path::new("x.custom")),
            "application/x-custom"
        );
        assert_eq!(
            types.for_path(Path::new("x.Custom")),
            "application/x-custom"
        );
        // Неизвестное расширение и файл без расширения — default_type.
        assert_eq!(types.for_path(Path::new("missing.xyz")), "text/plain");
        assert_eq!(types.for_path(Path::new("README")), "text/plain");
        // Несколько точек — используется последнее расширение.
        assert_eq!(types.for_path(Path::new("archive.tar.gz")), "text/plain");
        assert_eq!(types.default_type.as_deref(), Some("text/plain"));
        // Встроенная таблица не исчезает, если задан `types`.
        assert_eq!(
            types.for_path(Path::new("site.css")),
            "text/css; charset=utf-8"
        );
        assert_eq!(types.for_path(Path::new("image.png")), "image/png");
    }

    #[test]
    fn types_and_default_type_inherit_http_server_location() {
        let config = text_config(
            r#"
            events {}
            http {
                types { application/x-http http-ext; text/html shtml; }
                default_type application/x-http-default;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    types { application/x-server http-ext; application/x-server-ext server-ext; }
                    default_type application/x-server-default;
                    location /inherit { }
                    location /override {
                        types { application/x-location http-ext; application/x-loc-ext loc-ext; }
                        default_type application/x-loc-default;
                    }
                    location /loc-default { default_type text/x-loc-only; }
                    location /empty { types { } }
                }
                server {
                    listen 127.0.0.1:9;
                    server_name other.test;
                    root t2;
                }
            }
            "#,
        )
        .unwrap();
        let http = types_at(&config, 1, "/");
        assert_eq!(http.for_path(Path::new("a.http-ext")), "application/x-http");
        assert_eq!(
            http.for_path(Path::new("a.server-ext")),
            "application/x-http-default"
        );
        assert_eq!(http.for_path(Path::new("a.shtml")), "text/html");
        assert_eq!(http.for_path(Path::new("a.css")), "text/css; charset=utf-8");
        assert_eq!(
            http.default_type.as_deref(),
            Some("application/x-http-default")
        );

        let inherit = types_at(&config, 0, "/inherit");
        assert_eq!(
            inherit.for_path(Path::new("a.http-ext")),
            "application/x-server",
            "server-level types переопределяет http"
        );
        assert_eq!(
            inherit.for_path(Path::new("a.server-ext")),
            "application/x-server-ext"
        );
        assert_eq!(
            inherit.for_path(Path::new("a.unknown")),
            "application/x-server-default"
        );

        let override_loc = types_at(&config, 0, "/override");
        assert_eq!(
            override_loc.for_path(Path::new("a.http-ext")),
            "application/x-location"
        );
        assert_eq!(
            override_loc.for_path(Path::new("a.loc-ext")),
            "application/x-loc-ext"
        );
        assert_eq!(
            override_loc.for_path(Path::new("a.server-ext")),
            "application/x-server-ext",
            "location добавляет свои расширения к унаследованным"
        );
        assert_eq!(
            override_loc.for_path(Path::new("a.unknown")),
            "application/x-loc-default"
        );
        assert_eq!(
            override_loc.for_path(Path::new("a.css")),
            "text/css; charset=utf-8"
        );

        let loc_default = types_at(&config, 0, "/loc-default");
        assert_eq!(
            loc_default.for_path(Path::new("a.http-ext")),
            "application/x-server",
            "без своего types location наследует таблицу server"
        );
        assert_eq!(
            loc_default.for_path(Path::new("a.unknown")),
            "text/x-loc-only"
        );

        let empty = types_at(&config, 0, "/empty");
        assert_eq!(
            empty.for_path(Path::new("a.http-ext")),
            "application/x-server",
            "явный пустой types {{}} не очищает унаследованную таблицу"
        );
        assert_eq!(
            empty.for_path(Path::new("a.loc-ext")),
            "application/x-server-default"
        );
    }

    #[test]
    fn default_type_allows_quoted_parameters() {
        let config = text_config(
            r#"
            events {}
            http {
                default_type "text/plain; charset=windows-1251";
                server { listen 127.0.0.1:9; root t; }
            }
            "#,
        )
        .unwrap();
        let types = &config.sites[0].locations[0].reply.types;
        assert_eq!(
            types.for_path(Path::new("README")),
            "text/plain; charset=windows-1251"
        );
        assert_eq!(
            types.default_type.as_deref(),
            Some("text/plain; charset=windows-1251")
        );
    }

    #[test]
    fn include_mime_types_relative_to_config_and_inside_types_block() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(
            dir.path().join("mime.types"),
            r#"
            # типичный mime.types из nginx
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
        std::fs::create_dir(dir.path().join("conf.d")).unwrap();
        std::fs::write(
            dir.path().join("conf.d").join("inner.types"),
            "types { image/x-inner inner; }\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("conf.d").join("bare.types"),
            "image/x-bare bare;\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("conf.d").join("server.types"),
            "types { application/x-srv srv; }\n",
        )
        .unwrap();
        let root = dir.path().display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{}}
                http {{
                    include mime.types;
                    server {{
                        listen 127.0.0.1:9;
                        root "{root}";
                        include conf.d/server.types;
                        location / {{
                            types {{
                                include conf.d/inner.types;
                                application/x-extra extra EXTRA2;
                            }}
                        }}
                        location /bare {{
                            types {{ include conf.d/bare.types; }}
                        }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = load(&conf).unwrap();
        let types = types_at(&config, 0, "/");
        assert_eq!(types.for_path(Path::new("index.html")), "text/html");
        assert_eq!(types.for_path(Path::new("site.css")), "text/css");
        assert_eq!(types.for_path(Path::new("app.js")), "text/javascript");
        assert_eq!(types.for_path(Path::new("data.json")), "application/json");
        assert_eq!(types.for_path(Path::new("font.woff2")), "font/woff2");
        assert_eq!(
            types.for_path(Path::new("x.custom")),
            "application/x-custom"
        );
        assert_eq!(types.for_path(Path::new("a.inner")), "image/x-inner");
        assert_eq!(types.for_path(Path::new("a.extra")), "application/x-extra");
        assert_eq!(types.for_path(Path::new("a.extra2")), "application/x-extra");
        assert_eq!(types.for_path(Path::new("a.srv")), "application/x-srv");
        assert_eq!(
            types.for_path(Path::new("a.unknown")),
            "application/octet-stream",
            "без default_type остаётся встроенный fallback"
        );
        let bare = types_at(&config, 0, "/bare");
        assert_eq!(bare.for_path(Path::new("a.bare")), "image/x-bare");
        assert_eq!(bare.for_path(Path::new("a.html")), "text/html");
        assert_eq!(
            bare.for_path(Path::new("a.inner")),
            "application/octet-stream"
        );
    }

    #[test]
    fn types_and_default_type_reject_bad_syntax() {
        let cases: [(&str, &str); 12] = [
            (
                "http { types { text/html; } server { listen 127.0.0.1:9; root t; } }",
                "нет расширений",
            ),
            (
                "http { types { html htm; } server { listen 127.0.0.1:9; root t; } }",
                "недопустимый MIME",
            ),
            (
                "http { types { text/html .html; } server { listen 127.0.0.1:9; root t; } }",
                "без ведущей точки",
            ),
            (
                "http { types { text/html \"\"; } server { listen 127.0.0.1:9; root t; } }",
                "пустое расширение",
            ),
            (
                "http { types { text/html html extra/bad; } server { listen 127.0.0.1:9; root t; } }",
                "недопустимое расширение",
            ),
            (
                "http { types text/html; server { listen 127.0.0.1:9; root t; } }",
                "не в этом блоке",
            ),
            (
                "http { types { text/html html; bogus { } } server { listen 127.0.0.1:9; root t; } }",
                "неизвестная директива bogus",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; types { bogus; } } }",
                "недопустимый MIME",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; default_type; } }",
                "default_type",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; default_type text/plain extra; } }",
                "default_type",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; default_type plain; } }",
                "недопустимый MIME",
            ),
            (
                "events { default_type text/plain; } http { server { listen 127.0.0.1:9; root t; } }",
                "не в этом блоке",
            ),
        ];
        for (text, needle) in cases {
            let err = text_config(text).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }
        let unknown =
            text_config("http { server { listen 127.0.0.1:9; root t; location / { types on; } } }")
                .unwrap_err();
        assert!(unknown.to_string().contains("не в этом блоке"), "{unknown}");
        let unknown =
            text_config("http { server { listen 127.0.0.1:9; root t; no_such_directive on; } }")
                .unwrap_err();
        assert!(
            unknown
                .to_string()
                .contains("неизвестная директива no_such_directive"),
            "{unknown}"
        );
    }

    /// Allowlist P0-04: имя, валидная строка, допустимо ли в server/location
    /// (в http допустимы все имена).
    const COMPAT_HINT_CASES: [(&str, &str, bool, bool); 7] = [
        ("tcp_nopush", "tcp_nopush on;", true, true),
        ("tcp_nodelay", "tcp_nodelay off;", true, true),
        ("gzip_buffers", "gzip_buffers 4 8k;", true, true),
        (
            "types_hash_max_size",
            "types_hash_max_size 2048;",
            true,
            true,
        ),
        (
            "types_hash_bucket_size",
            "types_hash_bucket_size 64;",
            true,
            true,
        ),
        (
            "server_names_hash_max_size",
            "server_names_hash_max_size 512;",
            false,
            false,
        ),
        (
            "server_names_hash_bucket_size",
            "server_names_hash_bucket_size 64;",
            false,
            false,
        ),
    ];

    /// Вставить строку директивы в выбранный HTTP-контекст.
    fn hint_in(scope: &str, line: &str) -> Result<Config, ConfigError> {
        let text = match scope {
            "http" => {
                format!("events {{}} http {{ {line} server {{ listen 127.0.0.1:9; root t; }} }}")
            }
            "server" => {
                format!("events {{}} http {{ server {{ listen 127.0.0.1:9; root t; {line} }} }}")
            }
            "location" => format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {line} }} }} }}"
            ),
            "events" => {
                format!("events {{ {line} }} http {{ server {{ listen 127.0.0.1:9; root t; }} }}")
            }
            other => panic!("неизвестный контекст {other}"),
        };
        text_config(&text)
    }

    /// Как `hint_in`, но в location есть `proxy_pass` — тогда срабатывает
    /// `build_proxy` с nginx-проверками размеров буферов.
    fn buffering_conf(scope: &str, line: &str) -> Result<Config, ConfigError> {
        let pass = "proxy_pass http://127.0.0.1:1;";
        match scope {
            "http" => text_config(&format!(
                "events {{}} http {{ {line} server {{ listen 127.0.0.1:9; root t; location / {{ {pass} }} }} }}"
            )),
            "server" => text_config(&format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; {line} location / {{ {pass} }} }} }}"
            )),
            "location" => text_config(&format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {line} {pass} }} }} }}"
            )),
            other => hint_in(other, line),
        }
    }

    #[test]
    fn compat_hint_registry_is_exact_allowlist() {
        let names: Vec<&str> = COMPAT_HINTS.iter().map(|hint| hint.name).collect();
        assert_eq!(
            names,
            vec![
                "tcp_nopush",
                "tcp_nodelay",
                "gzip_buffers",
                "types_hash_max_size",
                "types_hash_bucket_size",
                "server_names_hash_max_size",
                "server_names_hash_bucket_size",
            ]
        );
        assert_eq!(
            COMPAT_HINT_CASES
                .iter()
                .map(|case| case.0)
                .collect::<Vec<_>>(),
            names
        );
        // Смысловые и иные снятые директивы в allowlist не входят.
        for closed in [
            "aio",
            "directio",
            "http2_push",
            "output_buffers",
            "gunzip_buffers",
            "client_body_buffer_size",
            "ssl_session_cache",
            "log_format",
            "access_log",
        ] {
            assert!(
                !is_compat_hint_name(closed),
                "{closed} не должен быть compatibility hint"
            );
        }
    }

    #[test]
    fn compat_hints_accept_valid_values_in_nginx_contexts_and_warn() {
        for (name, line, in_server, in_location) in COMPAT_HINT_CASES {
            for scope in ["http", "server", "location"] {
                let allowed = scope == "http"
                    || (scope == "server" && in_server)
                    || (scope == "location" && in_location);
                match hint_in(scope, line) {
                    Ok(config) => {
                        assert!(allowed, "{name} не должен приниматься в {scope}");
                        assert_eq!(
                            config.warnings,
                            vec![compat_hint_warning(name)],
                            "{name} в {scope}"
                        );
                        let warning = &config.warnings[0];
                        assert!(warning.contains(name), "{name}: {warning}");
                        assert!(warning.contains("compatibility hint"), "{warning}");
                        assert!(warning.contains("no-op"), "{warning}");
                    }
                    Err(err) => {
                        assert!(!allowed, "{name} должен приниматься в {scope}: {err}");
                        assert!(
                            err.to_string().contains("не в этом блоке"),
                            "{name} в {scope}: {err}"
                        );
                    }
                }
            }
            // В events этих директив нет.
            let err = hint_in("events", line).unwrap_err();
            assert!(
                err.to_string().contains("неизвестная директива"),
                "{name} в events: {err}"
            );
        }
        // Обе формы булевого значения допустимы.
        assert!(hint_in("http", "tcp_nopush off;").is_ok());
        assert!(hint_in("http", "tcp_nodelay on;").is_ok());
    }

    #[test]
    fn compat_hints_warn_once_per_name_without_changing_behavior() {
        let config = text_config(
            r#"
            events {}
            http {
                tcp_nopush on;
                tcp_nodelay on;
                gzip_buffers 4 8k;
                types_hash_max_size 2048;
                types_hash_bucket_size 64;
                server_names_hash_max_size 512;
                server_names_hash_bucket_size 64;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    tcp_nopush off;
                    location / {
                        tcp_nopush off;
                    }
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(config.warnings.len(), 7, "{:?}", config.warnings);
        for (name, ..) in COMPAT_HINT_CASES {
            let needle = format!("директива {name} ");
            let count = config
                .warnings
                .iter()
                .filter(|warning| warning.contains(&needle))
                .count();
            assert_eq!(count, 1, "{name}: {:?}", config.warnings);
        }
        // Никаких других предупреждений (в частности, на повторные вхождения).
        assert!(config
            .warnings
            .iter()
            .all(|warning| warning.starts_with("директива ") && warning.ends_with("(no-op)")));
        // Поведение не изменилось: это no-op.
        let reply = &config.sites[0].locations[0].reply;
        assert!(!reply.gzip.on);
        assert_eq!(reply.gzip.level, 1);
        assert_eq!(
            reply.types.for_path(Path::new("index.html")),
            "text/html; charset=utf-8"
        );
        // Без hint-директив предупреждений нет.
        let clean =
            text_config("events {} http { server { listen 127.0.0.1:9; root t; location / { } } }")
                .unwrap();
        assert!(clean.warnings.is_empty(), "{:?}", clean.warnings);
    }

    #[test]
    fn compat_hints_reject_invalid_values() {
        let cases = [
            ("server", "tcp_nopush maybe;", "tcp_nopush"),
            ("location", "tcp_nodelay 0;", "tcp_nodelay"),
            ("http", "gzip_buffers 4;", "gzip_buffers"),
            ("http", "gzip_buffers four 8k;", "gzip_buffers"),
            ("http", "gzip_buffers 0 8k;", "gzip_buffers"),
            ("http", "gzip_buffers 4 8x;", "gzip_buffers"),
            ("http", "gzip_buffers 4 8k extra;", "gzip_buffers"),
            ("http", "types_hash_max_size 1k;", "types_hash_max_size"),
            ("http", "types_hash_max_size;", "types_hash_max_size"),
            (
                "http",
                "types_hash_bucket_size many;",
                "types_hash_bucket_size",
            ),
            (
                "http",
                "server_names_hash_max_size 1k;",
                "server_names_hash_max_size",
            ),
            (
                "http",
                "server_names_hash_bucket_size;",
                "server_names_hash_bucket_size",
            ),
            (
                "http",
                "server_names_hash_bucket_size 64 64;",
                "server_names_hash_bucket_size",
            ),
        ];
        for (scope, line, name) in cases {
            let err = hint_in(scope, line).unwrap_err();
            let message = err.to_string();
            assert!(message.contains(name), "{scope}: {line} -> {message}");
            assert!(
                !message.contains("compatibility hint"),
                "invalid value не должен считаться hint: {message}"
            );
        }
    }

    #[test]
    fn non_allowlisted_performance_directives_stay_errors() {
        let cases = [
            ("http", "aio on;", "aio"),
            ("http", "directio 4m;", "directio"),
            ("http", "http2_push /app.js;", "http2_push"),
            ("http", "output_buffers 1 32k;", "output_buffers"),
            ("http", "gunzip_buffers 16 8k;", "gunzip_buffers"),
            (
                "http",
                "client_body_in_single_buffer on;",
                "client_body_in_single_buffer",
            ),
        ];
        for (scope, line, name) in cases {
            let err = hint_in(scope, line).unwrap_err();
            let message = err.to_string();
            assert!(message.contains(name), "{scope}: {line} -> {message}");
        }
    }

    /// Типичный фрагмент stock-конфига: все hint-директивы + `include
    /// mime.types;`. Конфиг должен загрузиться с warnings, сервер — ответить.
    #[tokio::test]
    async fn stock_compat_hints_load_and_serve_with_warnings() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("index.html"), "FROMSTOCK").unwrap();
        std::fs::write(
            dir.path().join("mime.types"),
            "types { text/html html htm; text/css css; }\n",
        )
        .unwrap();
        let root = dir.path().display().to_string().replace('\\', "/");
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            format!(
                r#"
                events {{ worker_connections 64; }}
                http {{
                    include mime.types;
                    default_type application/octet-stream;
                    sendfile on;
                    tcp_nopush on;
                    tcp_nodelay on;
                    keepalive_timeout 65;
                    sendfile_max_chunk 1m;
                    gzip_buffers 4 8k;
                    types_hash_max_size 2048;
                    types_hash_bucket_size 64;
                    server_names_hash_max_size 512;
                    server_names_hash_bucket_size 64;
                    server {{
                        listen 127.0.0.1:0;
                        root "{root}";
                        index index.html;
                        location / {{ }}
                    }}
                }}
                "#
            ),
        )
        .unwrap();
        let config = load(&conf).unwrap();
        assert_eq!(config.warnings.len(), 7, "{:?}", config.warnings);
        for (name, ..) in COMPAT_HINT_CASES {
            assert!(
                config
                    .warnings
                    .iter()
                    .any(|warning| warning.contains(&format!("директива {name} "))),
                "{name}: {:?}",
                config.warnings
            );
        }
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });
        let response = ask(
            addr,
            "GET /index.html HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let lower = response.to_ascii_lowercase();
        assert!(lower.contains("200 ok"), "{response}");
        assert!(lower.contains("content-type: text/html"), "{response}");
        assert!(response.contains("FROMSTOCK"), "{response}");
        shutdown.cancel();
        serve.await.unwrap();
    }

    #[test]
    fn proxy_buffering_defaults_and_inheritance_follow_nginx() {
        let defaults = text_config(
            "events {} http { server { listen 127.0.0.1:9; location / { proxy_pass http://127.0.0.1:1; } } }",
        )
        .unwrap();
        let buffers = &defaults.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .buffers;
        assert!(buffers.buffering);
        assert!(buffers.request_buffering);
        assert_eq!(buffers.buffer_size, 4096);
        assert_eq!(buffers.buffers, 8);
        assert_eq!(buffers.busy_buffers_size, 8192);
        assert_eq!(buffers.max_temp_file_size, 1024 * 1024 * 1024);
        assert_eq!(buffers.temp_file_write_size, 8192);
        assert_eq!(buffers.temp_levels, vec![1, 2]);
        let temp_root = std::env::temp_dir();
        assert_eq!(buffers.temp_path.parent(), Some(temp_root.as_path()));
        assert_ne!(buffers.temp_path, temp_root.join("nginr-proxy-temp"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let meta = std::fs::symlink_metadata(&buffers.temp_path).unwrap();
            assert!(meta.is_dir());
            assert_eq!(meta.permissions().mode() & 0o777, 0o700);
        }

        let config = text_config(
            r#"
            events {}
            http {
                proxy_buffering off;
                proxy_request_buffering off;
                proxy_buffer_size 16k;
                proxy_buffers 16 8k;
                proxy_busy_buffers_size 24k;
                proxy_max_temp_file_size 64m;
                proxy_temp_file_write_size 16k;
                proxy_temp_path /spool/proxy 1 2;
                server {
                    listen 127.0.0.1:9;
                    proxy_buffering on;
                    location /a { proxy_pass http://127.0.0.1:1; }
                    location /b {
                        proxy_buffer_size 8k;
                        proxy_buffers 8 8k;
                        proxy_busy_buffers_size 16k;
                        proxy_pass http://127.0.0.1:1;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let site = &config.sites[0];
        let a = &site.locations[0].proxy.as_ref().unwrap().buffers;
        assert!(a.buffering, "server overrides http");
        assert!(!a.request_buffering, "http value inherited by location");
        assert_eq!(a.buffer_size, 16 * 1024);
        assert_eq!(a.buffers, 16);
        assert_eq!(a.busy_buffers_size, 24 * 1024);
        assert_eq!(a.max_temp_file_size, 64 * 1024 * 1024);
        assert_eq!(a.temp_file_write_size, 16 * 1024);
        assert_eq!(a.temp_path, PathBuf::from("/spool/proxy"));
        assert_eq!(a.temp_levels, vec![1, 2]);
        let b = &site.locations[1].proxy.as_ref().unwrap().buffers;
        assert!(b.buffering);
        assert_eq!(b.buffer_size, 8 * 1024);
        assert_eq!(b.buffers, 8);
        assert_eq!(b.busy_buffers_size, 16 * 1024);
        assert_eq!(b.max_temp_file_size, 64 * 1024 * 1024);
        assert_eq!(b.temp_file_write_size, 16 * 1024);
        assert_eq!(b.temp_path, PathBuf::from("/spool/proxy"));
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    }

    #[test]
    fn proxy_buffering_directives_accept_only_own_contexts() {
        let cases = [
            "proxy_buffering on;",
            "proxy_request_buffering off;",
            "proxy_buffer_size 4k;",
            "proxy_buffers 8 4k;",
            "proxy_busy_buffers_size 8k;",
            "proxy_max_temp_file_size 0;",
            "proxy_max_temp_file_size 1024m;",
            "proxy_temp_file_write_size 64k;",
            "proxy_temp_path /spool 1 2;",
        ];
        for line in cases {
            for scope in ["http", "server", "location"] {
                let config = hint_in(scope, line).unwrap_or_else(|err| {
                    panic!("{scope}: {line} -> {err}");
                });
                assert!(config.warnings.is_empty(), "{scope}: {line}");
            }
            let err = hint_in("events", line).unwrap_err();
            assert!(
                err.to_string().contains("не в этом блоке"),
                "events: {line} -> {err}"
            );
        }
    }

    #[test]
    fn proxy_buffering_directives_reject_duplicates_and_bad_values() {
        let duplicates = [
            ("http", "proxy_buffering on; proxy_buffering off;"),
            (
                "server",
                "proxy_request_buffering on; proxy_request_buffering on;",
            ),
            ("location", "proxy_buffer_size 4k; proxy_buffer_size 8k;"),
            ("location", "proxy_buffers 8 4k; proxy_buffers 8 4k;"),
            (
                "location",
                "proxy_busy_buffers_size 8k; proxy_busy_buffers_size 8k;",
            ),
            (
                "http",
                "proxy_max_temp_file_size 1g; proxy_max_temp_file_size 2g;",
            ),
            (
                "http",
                "proxy_temp_file_write_size 8k; proxy_temp_file_write_size 16k;",
            ),
            (
                "location",
                "proxy_temp_path /spool/a; proxy_temp_path /spool/b;",
            ),
        ];
        for (scope, line) in duplicates {
            let err = buffering_conf(scope, line).unwrap_err();
            assert!(
                err.to_string().contains("уже задана"),
                "{scope}: {line} -> {err}"
            );
        }

        let invalid = [
            ("http", "proxy_buffering 1;", "proxy_buffering"),
            ("http", "proxy_buffering;", "аргумент"),
            ("http", "proxy_buffering on off;", "аргумент"),
            (
                "http",
                "proxy_request_buffering no;",
                "proxy_request_buffering",
            ),
            ("location", "proxy_buffer_size big;", "proxy_buffer_size"),
            ("location", "proxy_buffer_size 0;", "proxy_buffer_size"),
            ("location", "proxy_buffer_size;", "proxy_buffer_size"),
            ("location", "proxy_buffers 8;", "proxy_buffers"),
            ("location", "proxy_buffers 8 4x;", "proxy_buffers"),
            ("http", "proxy_buffers -1 4k;", "proxy_buffers"),
            ("http", "proxy_buffers 8 0;", "proxy_buffers"),
            (
                "http",
                "proxy_busy_buffers_size 4k 4k;",
                "proxy_busy_buffers_size",
            ),
            (
                "http",
                "proxy_busy_buffers_size 0;",
                "proxy_busy_buffers_size",
            ),
            (
                "http",
                "proxy_temp_file_write_size 2k;",
                "proxy_temp_file_write_size",
            ),
            (
                "http",
                "proxy_max_temp_file_size 2k;",
                "proxy_max_temp_file_size",
            ),
            (
                "http",
                "proxy_max_temp_file_size;",
                "proxy_max_temp_file_size",
            ),
            ("http", "proxy_temp_path;", "proxy_temp_path"),
            ("http", "proxy_temp_path /spool 1 2 3 4;", "proxy_temp_path"),
            ("http", "proxy_temp_path /spool 0;", "proxy_temp_path"),
            ("http", "proxy_temp_path /spool 4;", "proxy_temp_path"),
            ("http", "proxy_temp_path $temp 1 2;", "proxy_temp_path"),
        ];
        for (scope, line, name) in invalid {
            let err = buffering_conf(scope, line).unwrap_err();
            let message = err.to_string();
            assert!(message.contains(name), "{scope}: {line} -> {message}");
        }

        // nginx-проверки ngx_http_proxy_merge_loc_conf по размерам.
        for (line, needle) in [
            ("proxy_buffers 1 4k;", "at least 2"),
            (
                "proxy_buffers 2 4k; proxy_busy_buffers_size 8k;",
                "minus one buffer",
            ),
            ("proxy_busy_buffers_size 2k;", "proxy_busy_buffers_size"),
            ("proxy_busy_buffers_size 64k;", "minus one buffer"),
            (
                "proxy_temp_file_write_size 2k;",
                "proxy_temp_file_write_size",
            ),
            ("proxy_max_temp_file_size 2k;", "proxy_max_temp_file_size"),
            ("proxy_buffer_size 32k;", "proxy_busy_buffers_size"),
        ] {
            let err = buffering_conf("location", line).unwrap_err();
            let message = err.to_string();
            assert!(message.contains(needle), "{line} -> {message}");
        }
        // proxy_max_temp_file_size 0 — законное отключение temp-файлов.
        buffering_conf("location", "proxy_max_temp_file_size 0;").unwrap();

        // Значения наследуются и проверяются в итоговом location: дочерний
        // proxy_buffers со своим size меняет и размер для busy-проверки.
        let err = buffering_conf(
            "location",
            "proxy_buffers 8 16k; proxy_busy_buffers_size 8k;",
        )
        .unwrap_err();
        assert!(err.to_string().contains("proxy_busy_buffers_size"), "{err}");
    }

    #[test]
    fn client_body_buffer_and_temp_inherit_and_override() {
        let defaults =
            text_config("events {} http { server { listen 127.0.0.1:9; root t; location / {} } }")
                .unwrap();
        let body = &defaults.sites[0].locations[0].reply.client_body;
        let expected_buffer = if usize::BITS >= 64 {
            16 * 1024
        } else {
            8 * 1024
        };
        assert_eq!(body.buffer_size, expected_buffer);
        assert_eq!(
            body.temp_path.parent(),
            Some(std::env::temp_dir().as_path())
        );
        let temp_name = body.temp_path.file_name().unwrap().to_str().unwrap();
        assert!(
            temp_name.starts_with("nginr-client-temp-")
                && temp_name.len() > "nginr-client-temp-".len(),
            "{temp_name}"
        );
        assert!(
            !body.temp_path.exists(),
            "временный каталог не должен создаваться до spill"
        );
        assert_eq!(body.temp_levels, vec![1, 2]);

        let config = text_config(
            r#"
            events {}
            http {
                client_body_buffer_size 32k;
                client_body_temp_path /spool/client 2 3;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    client_body_buffer_size 8k;
                    location /a { }
                    location /b {
                        client_body_buffer_size 4k;
                        client_body_temp_path /other;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let site = &config.sites[0];
        let a = &site.locations[0].reply.client_body;
        assert_eq!(a.buffer_size, 8 * 1024, "server перекрывает http");
        assert_eq!(a.temp_path, PathBuf::from("/spool/client"));
        assert_eq!(a.temp_levels, vec![2, 3]);
        let b = &site.locations[1].reply.client_body;
        assert_eq!(b.buffer_size, 4 * 1024);
        assert_eq!(b.temp_path, PathBuf::from("/other"));
        assert!(
            b.temp_levels.is_empty(),
            "свой путь без уровней — без подкаталогов"
        );
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    }

    #[test]
    fn client_body_temp_relative_path_is_config_dir_relative() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("nginx.conf");
        std::fs::write(
            &conf,
            "events {} http { client_body_temp_path spool/client 3 2; server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        let config = load(&conf).unwrap();
        let body = &config.sites[0].locations[0].reply.client_body;
        assert_eq!(body.temp_path, dir.path().join("spool/client"));
        assert_eq!(body.temp_levels, vec![3, 2]);
    }

    #[test]
    fn client_max_body_size_zero_disables_the_limit() {
        let config = text_config(
            "events {} http { client_max_body_size 0; server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        assert_eq!(config.max_body_bytes, u64::MAX);
        assert_eq!(
            config.max_response_body_bytes,
            1024 * 1024,
            "отключение лимита запроса не снимает защиту фильтров ответа"
        );
        let limited = text_config(
            "events {} http { client_max_body_size 2m; server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        assert_eq!(limited.max_body_bytes, 2 * 1024 * 1024);
        assert_eq!(limited.max_response_body_bytes, 2 * 1024 * 1024);
        let err = text_config(
            "events {} http { client_max_body_size big; server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap_err();
        assert!(err.to_string().contains("не размер"), "{err}");
    }

    #[test]
    fn client_body_directives_validate_context_duplicates_and_values() {
        for line in [
            "client_body_buffer_size 8k;",
            "client_body_buffer_size 0;",
            "client_body_temp_path /spool/client 1 2 3;",
        ] {
            for scope in ["http", "server", "location"] {
                let config = hint_in(scope, line).unwrap_or_else(|err| {
                    panic!("{scope}: {line} -> {err}");
                });
                assert!(config.warnings.is_empty(), "{scope}: {line}");
            }
            let err = hint_in("events", line).unwrap_err();
            assert!(
                err.to_string().contains("не в этом блоке"),
                "events: {line} -> {err}"
            );
        }

        for (scope, line) in [
            (
                "http",
                "client_body_buffer_size 8k; client_body_buffer_size 8k;",
            ),
            (
                "server",
                "client_body_buffer_size 4k; client_body_buffer_size 8k;",
            ),
            (
                "location",
                "client_body_buffer_size 8k; client_body_buffer_size 4k;",
            ),
            (
                "http",
                "client_body_temp_path /a; client_body_temp_path /a;",
            ),
            (
                "server",
                "client_body_temp_path /a 1; client_body_temp_path /b;",
            ),
            (
                "location",
                "client_body_temp_path /a; client_body_temp_path /b;",
            ),
        ] {
            let err = hint_in(scope, line).unwrap_err();
            assert!(
                err.to_string().contains("повторяется"),
                "{scope}: {line} -> {err}"
            );
        }

        // Одинаковая директива на разных уровнях — это наследование/override, не duplicate.
        text_config(
            "events {} http { client_body_buffer_size 8k; server { listen 127.0.0.1:9; root t; client_body_buffer_size 4k; location / { client_body_buffer_size 2k; } } }",
        )
        .unwrap();

        for (scope, line, name) in [
            (
                "http",
                "client_body_buffer_size big;",
                "client_body_buffer_size",
            ),
            (
                "http",
                "client_body_buffer_size 8k 8k;",
                "client_body_buffer_size",
            ),
            (
                "http",
                "client_body_buffer_size;",
                "client_body_buffer_size",
            ),
            (
                "http",
                "client_body_buffer_size off;",
                "client_body_buffer_size",
            ),
            ("http", "client_body_temp_path;", "client_body_temp_path"),
            (
                "http",
                "client_body_temp_path /spool 1 2 3 4;",
                "client_body_temp_path",
            ),
            (
                "http",
                "client_body_temp_path /spool 0;",
                "client_body_temp_path",
            ),
            (
                "http",
                "client_body_temp_path /spool 4;",
                "client_body_temp_path",
            ),
            (
                "http",
                "client_body_temp_path /spool abc;",
                "client_body_temp_path",
            ),
            (
                "http",
                "client_body_temp_path $temp 1 2;",
                "client_body_temp_path",
            ),
        ] {
            let err = hint_in(scope, line).unwrap_err();
            let message = err.to_string();
            assert!(message.contains(name), "{scope}: {line} -> {message}");
        }
    }

    fn log_path(path: &Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    #[test]
    fn log_format_and_access_log_inherit_per_location() {
        let dir = tempfile::tempdir().unwrap();
        let http_log = log_path(&dir.path().join("http-access.log"));
        let loc_log = log_path(&dir.path().join("loc-access.log"));
        let text = format!(
            r#"
            events {{}}
            http {{
                log_format custom escape=default '$remote_addr "$request" $status';
                access_log "{http_log}" custom;
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    location / {{ }}
                    location /quiet {{ access_log off; }}
                    location /own {{ access_log "{loc_log}"; }}
                }}
            }}
            "#
        );
        let config = text_config(&text).unwrap();
        assert!(config.error_log.is_none());
        let site = &config.sites[0];
        let inherited = &site.locations[0].reply.access_logs;
        assert_eq!(inherited.len(), 1);
        assert_eq!(inherited[0].format.name, "custom");
        assert!(site.locations[1].reply.access_logs.is_empty());
        let own = &site.locations[2].reply.access_logs;
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].format.name, "combined");
        assert_eq!(own[0].path().unwrap(), Path::new(&loc_log));
        // Один и тот же путь — общий append-обработчик.
        assert!(!Arc::ptr_eq(
            inherited[0].file().unwrap(),
            own[0].file().unwrap()
        ));
        // Файл создаётся при разборе (append), а не при первом запросе.
        assert!(dir.path().join("http-access.log").exists());
        assert!(dir.path().join("loc-access.log").exists());
    }

    #[test]
    fn server_and_location_share_the_same_log_file_handle() {
        let dir = tempfile::tempdir().unwrap();
        let log = log_path(&dir.path().join("shared.log"));
        let text = format!(
            r#"
            events {{}}
            http {{
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    access_log "{log}";
                    location / {{ }}
                    location /more {{ access_log "{log}"; }}
                }}
            }}
            "#
        );
        let config = text_config(&text).unwrap();
        let site = &config.sites[0];
        let server_sink = &site.reply.access_logs[0];
        let inherited = &site.locations[0].reply.access_logs[0];
        let own = &site.locations[1].reply.access_logs[0];
        assert!(Arc::ptr_eq(
            server_sink.file().unwrap(),
            inherited.file().unwrap()
        ));
        assert!(Arc::ptr_eq(
            server_sink.file().unwrap(),
            own.file().unwrap()
        ));
    }

    #[test]
    fn error_log_is_inherited_and_overridden() {
        let dir = tempfile::tempdir().unwrap();
        let main = log_path(&dir.path().join("main-error.log"));
        let http = log_path(&dir.path().join("http-error.log"));
        let text = format!(
            r#"
            error_log "{main}" warn;
            events {{}}
            http {{
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    location / {{ }}
                }}
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    error_log off;
                    location / {{ }}
                    location /debug {{ error_log stderr info; }}
                }}
            }}
            "#
        );
        let config = text_config(&text).unwrap();
        let main_sink = config.error_log.as_ref().unwrap();
        assert_eq!(main_sink.entries().len(), 1);
        assert_eq!(main_sink.entries()[0].level, LogLevel::Warn);
        assert!(matches!(
            main_sink.entries()[0].target,
            ErrorLogTarget::File(_)
        ));
        let first = &config.sites[0].locations[0].reply.error_log;
        assert!(matches!(
            first
                .as_ref()
                .and_then(|log| log.entries().first())
                .map(|entry| &entry.target),
            Some(ErrorLogTarget::File(_))
        ));
        // http error_log имеет приоритет над main и наследуется server/location.
        let text = text.replace(
            r#"http {"#,
            &format!("http {{\n                error_log \"{http}\" error;"),
        );
        let config = text_config(&text).unwrap();
        let root = config.sites[0].locations[0]
            .reply
            .error_log
            .clone()
            .unwrap();
        let root_entry = &root.entries()[0];
        assert!(
            matches!(root_entry.target, ErrorLogTarget::File(ref file) if file.path() == Path::new(&http))
        );
        assert_eq!(root_entry.level, LogLevel::Error);
        // server error_log off сильнее унаследованного http.
        assert!(matches!(
            config.sites[1].locations[0]
                .reply
                .error_log
                .as_ref()
                .and_then(|log| log.entries().first())
                .map(|entry| &entry.target),
            Some(ErrorLogTarget::Off)
        ));
        let debug = config.sites[1].locations[1]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(debug.entries().len(), 1);
        assert!(matches!(debug.entries()[0].target, ErrorLogTarget::Stderr));
        assert_eq!(debug.entries()[0].level, LogLevel::Info);
    }

    #[test]
    fn log_directives_reject_unknown_formats_variables_and_unsupported_options() {
        let dir = tempfile::tempdir().unwrap();
        let log = log_path(&dir.path().join("a.log"));
        let base = |http: &str| {
            format!(
                "events {{}} http {{ {http} server {{ listen 127.0.0.1:9; root t; location / {{}} }} }}"
            )
        };
        let err = text_config(&base(&format!("access_log \"{log}\" missing;"))).unwrap_err();
        assert!(err.to_string().contains("неизвестный формат"), "{err}");
        let err = text_config(&base("log_format bad '$nosuch';")).unwrap_err();
        assert!(err.to_string().contains("ещё не принимается"), "{err}");
        // $upstream_* в этот пакет не входят: явная ошибка, а не пустое значение.
        let err = text_config(&base("log_format up '$upstream_addr';")).unwrap_err();
        assert!(err.to_string().contains("ещё не принимается"), "{err}");
        let err = text_config(&base(
            "log_format twice '$status'; log_format twice '$bytes_sent';",
        ))
        .unwrap_err();
        assert!(err.to_string().contains("повторяется"), "{err}");
        let err = text_config(&base("log_format combined '$status';")).unwrap_err();
        assert!(err.to_string().contains("повторяется"), "{err}");
        let err = text_config(&base("log_format bad escape=weird '$status';")).unwrap_err();
        assert!(err.to_string().contains("escape="), "{err}");
        let err = text_config(&base("log_format empty;")).unwrap_err();
        assert!(err.to_string().contains("пустая строка"), "{err}");
        let err =
            text_config(&base(&format!("access_log \"{log}\" combined buffer=0;"))).unwrap_err();
        assert!(err.to_string().contains("buffer"), "{err}");
        let err =
            text_config(&base(&format!("access_log \"{log}\" combined gzip=10;"))).unwrap_err();
        assert!(err.to_string().contains("gzip"), "{err}");
        let err =
            text_config(&base(&format!("access_log \"{log}\" combined if=$nosuch;"))).unwrap_err();
        assert!(err.to_string().contains("$nosuch"), "{err}");
        // log_format только в http.
        let err = text_config(
            "events {} http { server { listen 127.0.0.1:9; root t; log_format x '$status'; } }",
        )
        .unwrap_err();
        assert!(err.to_string().contains("log_format"), "{err}");
        // error_log: неизвестный уровень и отсутствующий syslog server.
        let err = text_config("error_log stderr loud; events {} http {}").unwrap_err();
        assert!(err.to_string().contains("уровень"), "{err}");
        let err = text_config("error_log syslog:facility=local0; events {} http {}").unwrap_err();
        assert!(err.to_string().contains("syslog"), "{err}");
        // Невозможный путь: ошибка открытия называет путь.
        let missing = log_path(&dir.path().join("no-such-dir").join("x.log"));
        let err = text_config(&base(&format!("access_log \"{missing}\";"))).unwrap_err();
        assert!(err.to_string().contains("no-such-dir"), "{err}");
        let err =
            text_config(&format!("error_log \"{missing}\"; events {{}} http {{}}")).unwrap_err();
        assert!(err.to_string().contains("no-such-dir"), "{err}");
    }

    #[test]
    fn set_variables_are_not_silently_empty_in_log_format() {
        let dir = tempfile::tempdir().unwrap();
        let log = log_path(&dir.path().join("set.log"));
        let text = format!(
            r#"
            events {{}}
            http {{
                log_format mine '$mine';
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    set $mine value;
                    location / {{ set $mine other; access_log "{log}" mine; }}
                }}
            }}
            "#
        );
        let err = text_config(&text).unwrap_err();
        assert!(err.to_string().contains("mine"), "{err}");
    }

    #[test]
    fn log_format_accepts_dynamic_cookie_and_sent_http_names() {
        let dir = tempfile::tempdir().unwrap();
        let log = log_path(&dir.path().join("dyn.log"));
        let text = format!(
            r#"
            events {{}}
            http {{
                log_format dyn escape=json '{{"sid":"$cookie_sid","ct":"$sent_http_content_type","rid":"$request_id","t":$request_time}}';
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    location / {{ access_log "{log}" dyn; }}
                }}
            }}
            "#
        );
        let config = text_config(&text).unwrap();
        let sink = &config.sites[0].locations[0].reply.access_logs[0];
        assert_eq!(sink.format.name, "dyn");
        assert_eq!(sink.format.escape, LogEscape::Json);
    }

    #[test]
    fn access_log_options_parse_validate_and_share_per_path_buffer() {
        let dir = tempfile::tempdir().unwrap();
        let mut serial = 0usize;
        let mut parse = |directives: &str| -> Result<Config, ConfigError> {
            let log = log_path(&dir.path().join(format!("case-{serial}.log")));
            serial += 1;
            let directives = directives.replace("@LOG@", &log);
            text_config(&format!(
                "events {{}} http {{ log_format test '$status'; server {{ listen 127.0.0.1:9; root t; location / {{ {directives} }} }} }}"
            ))
        };

        // Параметры после формата допустимы в любом порядке; gzip без buffer
        // включает буфер по умолчанию, flush без buffer — ошибка.
        for options in [
            "buffer=32k",
            "buffer=64K flush=1s",
            "flush=1s gzip",
            "gzip=9 buffer=1m",
            "if=$status",
            "if=$status$uri",
            "buffer=8k flush=1h30m gzip=6 if=$status",
            "buffer=1024",
            "gzip",
            "gzip=9 flush=1s",
            "gzip=1 gzip=9 buffer=1k buffer=2k flush=1s flush=2s if=$status if=$uri",
            "flush=100ms gzip=3 buffer=4k",
        ] {
            let result = parse(&format!("access_log \"@LOG@\" test {options};"));
            assert!(result.is_ok(), "{options}: {:?}", result.err());
        }

        let config =
            parse("access_log \"@LOG@\" test buffer=8k flush=1h30m gzip=6 if=$status$uri;")
                .unwrap();
        let sink = &config.sites[0].locations[0].reply.access_logs[0];
        assert_eq!(sink.format.name, "test");
        assert!(sink.condition.is_some());
        assert_eq!(
            sink.file().unwrap().path(),
            Path::new(&log_path(&dir.path().join("case-12.log")))
        );

        let config = parse("access_log \"@LOG@\" test;").unwrap();
        assert!(config.sites[0].locations[0].reply.access_logs[0]
            .condition
            .is_none());
        let config = parse("access_log \"@LOG@\";").unwrap();
        assert_eq!(
            config.sites[0].locations[0].reply.access_logs[0]
                .format
                .name,
            "combined"
        );

        for (options, needle) in [
            ("buffer=0", "buffer"),
            ("buffer=-1", "buffer"),
            ("buffer=1g", "buffer"),
            ("buffer=", "buffer"),
            ("buffer=abc", "buffer"),
            ("buffer=1.5k", "buffer"),
            ("flush=1s", "buffer"),
            ("flush=0", "flush"),
            ("flush=0s", "flush"),
            ("flush=abc", "flush"),
            ("flush=1M", "flush"),
            ("flush=1y", "flush"),
            ("gzip=0", "gzip"),
            ("gzip=10", "gzip"),
            ("gzip=", "gzip"),
            ("gzip=x", "gzip"),
            ("gzip=-1", "gzip"),
            ("if=$nosuch", "$nosuch"),
            ("unknown=1", "неизвестный параметр"),
            ("buffer", "неизвестный параметр"),
            ("gzipfoo", "неизвестный параметр"),
        ] {
            let err = parse(&format!("access_log \"@LOG@\" test {options};")).unwrap_err();
            assert!(
                err.to_string().contains(needle),
                "{options}: {needle}: {err}"
            );
        }

        let err = parse("access_log \"@LOG@\" buffer=1k;").unwrap_err();
        assert!(err.to_string().contains("неизвестный формат"), "{err}");

        // Один путь — один буфер: одинаковые параметры и несколько директив
        // допустимы, конфликтующие — ошибка nginx.
        let config = parse(
            "access_log \"@LOG@\" test buffer=1k flush=1s; access_log \"@LOG@\" test buffer=1k flush=1s;",
        )
        .unwrap();
        assert_eq!(config.sites[0].locations[0].reply.access_logs.len(), 2);
        let config =
            parse("access_log \"@LOG@\" test buffer=1k; access_log \"@LOG@\" test;").unwrap();
        assert_eq!(config.sites[0].locations[0].reply.access_logs.len(), 2);
        let err =
            parse("access_log \"@LOG@\" test buffer=1k; access_log \"@LOG@\" test buffer=2k;")
                .unwrap_err();
        assert!(err.to_string().contains("другими параметрами"), "{err}");
        let err = parse("access_log \"@LOG@\" test buffer=64k; access_log \"@LOG@\" test gzip;")
            .unwrap_err();
        assert!(err.to_string().contains("другими параметрами"), "{err}");

        // Условие наследуется вместе с приёмником.
        let inherited_log = log_path(&dir.path().join("inherited.log"));
        let inherited = text_config(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; access_log \"{inherited_log}\" combined if=$status; location / {{}} }} }}"
        ))
        .unwrap();
        let inherited_sink = &inherited.sites[0].locations[0].reply.access_logs[0];
        assert!(inherited_sink.condition.is_some());
        assert!(Arc::ptr_eq(
            inherited_sink,
            &inherited.sites[0].reply.access_logs[0]
        ));
    }

    fn syslog_config(directives: &str) -> Result<Config, ConfigError> {
        text_config(&format!(
            "events {{}} http {{ log_format probe '$status|$uri'; server {{ listen 127.0.0.1:9; root t; location / {{ {directives} }} }} }}"
        ))
    }

    #[test]
    fn access_log_syslog_parses_nginx_parameters_defaults_and_inheritance() {
        use crate::config::{SYSLOG_FACILITIES, SYSLOG_SEVERITIES};

        let config = syslog_config("access_log syslog:server=127.0.0.1;").unwrap();
        let access = &config.sites[0].locations[0].reply.access_logs[0];
        assert!(access.file().is_none() && access.path().is_none());
        assert_eq!(access.format.name, "combined");
        assert!(access.condition.is_none());
        let sink = access.syslog().unwrap();
        assert_eq!(
            sink.server(),
            &SyslogServer::Inet("127.0.0.1:514".parse().unwrap())
        );
        assert_eq!((sink.facility(), sink.severity()), (23, 6));
        assert_eq!(sink.priority(), 190);
        assert_eq!(sink.tag(), "nginx");
        assert!(sink.hostname().is_some_and(|name| !name.is_empty()));

        // Параметры syslog идут через запятую в любом порядке; format и if=
        // — обычные аргументы access_log.
        let config = syslog_config(
            "access_log syslog:facility=local0,server=127.0.0.1:1514,severity=debug,tag=My_Tag,nohostname probe if=$status;",
        )
        .unwrap();
        let access = &config.sites[0].locations[0].reply.access_logs[0];
        let sink = access.syslog().unwrap();
        assert_eq!(
            sink.server(),
            &SyslogServer::Inet("127.0.0.1:1514".parse().unwrap())
        );
        assert_eq!((sink.facility(), sink.severity()), (16, 7));
        assert_eq!(sink.priority(), 135);
        assert_eq!(sink.tag(), "My_Tag");
        assert_eq!(sink.hostname(), None);
        assert_eq!(access.format.name, "probe");
        assert!(access.condition.is_some());

        // nohostname можно повторять (nginx не считает это дублем).
        let config =
            syslog_config("access_log syslog:server=127.0.0.1,nohostname,nohostname;").unwrap();
        assert_eq!(
            config.sites[0].locations[0].reply.access_logs[0]
                .syslog()
                .unwrap()
                .hostname(),
            None
        );

        for (code, name) in SYSLOG_FACILITIES.iter().enumerate() {
            let config = syslog_config(&format!(
                "access_log syslog:server=127.0.0.1,facility={name};"
            ))
            .unwrap();
            assert_eq!(
                config.sites[0].locations[0].reply.access_logs[0]
                    .syslog()
                    .unwrap()
                    .facility(),
                code as u8,
                "{name}"
            );
        }
        for (code, name) in SYSLOG_SEVERITIES.iter().enumerate() {
            let config = syslog_config(&format!(
                "access_log syslog:server=127.0.0.1,severity={name};"
            ))
            .unwrap();
            assert_eq!(
                config.sites[0].locations[0].reply.access_logs[0]
                    .syslog()
                    .unwrap()
                    .severity(),
                code as u8,
                "{name}"
            );
        }

        // Несколько syslog-приёмников и файл на одном уровне; syslog
        // наследуется server→location, а собственный access_log отменяет
        // наследование.
        let dir = tempfile::tempdir().unwrap();
        let log = log_path(&dir.path().join("mixed.log"));
        let config = text_config(&format!(
            r#"events {{}} http {{ server {{ listen 127.0.0.1:9; root t;
                access_log syslog:server=127.0.0.1:1514;
                access_log "{log}" combined;
                access_log syslog:server=127.0.0.1:1515,tag=own;
                location /a {{ }}
                location /b {{ access_log syslog:server=127.0.0.1:1516,tag=local; }}
            }} }}"#
        ))
        .unwrap();
        let server = &config.sites[0].reply.access_logs;
        assert_eq!(server.len(), 3);
        assert_eq!(server[0].syslog().unwrap().tag(), "nginx");
        assert!(server[1].file().is_some());
        assert_eq!(server[2].syslog().unwrap().tag(), "own");
        let inherited = &config.sites[0].locations[0].reply.access_logs;
        assert_eq!(inherited.len(), 3);
        assert!(Arc::ptr_eq(&inherited[0], &server[0]));
        assert!(Arc::ptr_eq(&inherited[2], &server[2]));
        let own = &config.sites[0].locations[1].reply.access_logs;
        assert_eq!(own.len(), 1);
        assert_eq!(own[0].syslog().unwrap().tag(), "local");
    }

    #[test]
    fn access_log_syslog_rejects_invalid_parameters_buffering_and_extensions() {
        let long_tag = format!("access_log syslog:server=127.0.0.1,tag={};", "a".repeat(33));
        assert!(syslog_config(&long_tag)
            .unwrap_err()
            .to_string()
            .contains("32"));
        // 32 символа включительно допустимы.
        let max_tag = format!("access_log syslog:server=127.0.0.1,tag={};", "a".repeat(32));
        assert!(syslog_config(&max_tag).is_ok());

        for (directives, needle) in [
            ("access_log syslog:;", "syslog"),
            ("access_log syslog:server=127.0.0.1,;", "syslog"),
            ("access_log syslog:server=;", "syslog"),
            ("access_log syslog:facility=local0;", "syslog"),
            ("access_log syslog:server=127.0.0.1:0;", "syslog"),
            ("access_log syslog:server=127.0.0.1:65536;", "syslog"),
            ("access_log syslog:server=127.0.0.1:abc;", "syslog"),
            ("access_log syslog:server=127.0.0.1:+80;", "syslog"),
            ("access_log syslog:server=127.0.0.1/x;", "syslog"),
            ("access_log syslog:server=127.0.0.1?x;", "syslog"),
            ("access_log syslog:server=[::1;", "syslog"),
            ("access_log syslog:server=::1;", "syslog"),
            (
                "access_log syslog:server=127.0.0.1,server=127.0.0.1;",
                "duplicate",
            ),
            (
                "access_log syslog:server=127.0.0.1,facility=user,facility=mail;",
                "duplicate",
            ),
            (
                "access_log syslog:server=127.0.0.1,severity=info,severity=warn;",
                "duplicate",
            ),
            (
                "access_log syslog:server=127.0.0.1,tag=a,tag=b;",
                "duplicate",
            ),
            (
                "access_log syslog:server=127.0.0.1,facility=local8;",
                "facility",
            ),
            (
                "access_log syslog:server=127.0.0.1,facility=syslog;",
                "facility",
            ),
            (
                "access_log syslog:server=127.0.0.1,facility=LOCAL0;",
                "facility",
            ),
            ("access_log syslog:server=127.0.0.1,facility=;", "facility"),
            (
                "access_log syslog:server=127.0.0.1,severity=err;",
                "severity",
            ),
            (
                "access_log syslog:server=127.0.0.1,severity=warning;",
                "severity",
            ),
            (
                "access_log syslog:server=127.0.0.1,severity=INFO;",
                "severity",
            ),
            ("access_log syslog:server=127.0.0.1,severity=;", "severity"),
            ("access_log syslog:server=127.0.0.1,tag=bad-tag;", "tag"),
            ("access_log syslog:server=127.0.0.1,tag=tag.one;", "tag"),
            ("access_log syslog:server=127.0.0.1,tag=тег;", "tag"),
            ("access_log syslog:server=127.0.0.1,unknown=1;", "unknown"),
            ("access_log syslog:server=127.0.0.1,nofail;", "nofail"),
            ("access_log syslog:server=127.0.0.1,escape=json;", "escape"),
            (
                "access_log syslog:server=127.0.0.1,nohostname=1;",
                "nohostname",
            ),
            (
                "access_log syslog:server=127.0.0.1 missing;",
                "неизвестный формат",
            ),
            (
                "access_log syslog:server=127.0.0.1 buffer=1k;",
                "неизвестный формат",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe buffer=1k;",
                "cannot be buffered",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe gzip;",
                "cannot be buffered",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe gzip=9;",
                "cannot be buffered",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe flush=1s;",
                "buffer",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe buffer=1k flush=1s;",
                "cannot be buffered",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe if=$nosuch;",
                "$nosuch",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe escape=json;",
                "неизвестный параметр",
            ),
            (
                "access_log syslog:server=127.0.0.1 probe nofail;",
                "неизвестный параметр",
            ),
            ("access_log syslog:server=127.0.0.1; access_log off;", "off"),
        ] {
            let error = syslog_config(directives)
                .err()
                .unwrap_or_else(|| panic!("must be rejected: {directives}"))
                .to_string();
            assert!(
                error.contains(needle),
                "{directives}: want {needle:?} in {error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn access_log_syslog_accepts_unix_datagram_path_at_parse() {
        let config =
            syslog_config("access_log syslog:server=unix:/tmp/nginr-test.sock,tag=unix;").unwrap();
        let sink = config.sites[0].locations[0].reply.access_logs[0]
            .syslog()
            .unwrap();
        assert_eq!(
            sink.server(),
            &SyslogServer::Unix(PathBuf::from("/tmp/nginr-test.sock"))
        );
        assert_eq!(sink.tag(), "unix");
    }

    #[cfg(not(unix))]
    #[test]
    fn access_log_syslog_unix_path_is_config_error_without_unix_domains() {
        let error = syslog_config("access_log syslog:server=unix:/tmp/nginr-test.sock;")
            .unwrap_err()
            .to_string();
        assert!(error.contains("syslog"), "{error}");
    }

    #[test]
    fn error_log_syslog_parses_nginx_parameters_defaults_and_inheritance() {
        use crate::config::{SYSLOG_FACILITIES, SYSLOG_SEVERITIES};

        let config = syslog_config("error_log syslog:server=127.0.0.1;").unwrap();
        let log = config.sites[0].locations[0]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.entries()[0].level, LogLevel::Error);
        let ErrorLogTarget::Syslog(sink) = &log.entries()[0].target else {
            panic!("expected syslog error_log target");
        };
        assert_eq!(
            sink.server(),
            &SyslogServer::Inet("127.0.0.1:514".parse().unwrap())
        );
        assert_eq!((sink.facility(), sink.severity()), (23, 6));
        assert_eq!(sink.priority(), 190);
        assert_eq!(sink.tag(), "nginx");
        assert!(sink.hostname().is_some_and(|name| !name.is_empty()));

        // Параметры syslog идут через запятую в любом порядке; уровень —
        // обычный второй аргумент error_log и не входит в syslog-параметры.
        let config = syslog_config(
            "error_log syslog:facility=local0,server=127.0.0.1:1514,severity=debug,tag=My_Tag,nohostname debug;",
        )
        .unwrap();
        let log = config.sites[0].locations[0]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(log.entries().len(), 1);
        assert_eq!(log.entries()[0].level, LogLevel::Debug);
        let ErrorLogTarget::Syslog(sink) = &log.entries()[0].target else {
            panic!("expected syslog error_log target");
        };
        assert_eq!(
            sink.server(),
            &SyslogServer::Inet("127.0.0.1:1514".parse().unwrap())
        );
        assert_eq!((sink.facility(), sink.severity()), (16, 7));
        assert_eq!(sink.priority(), 135);
        assert_eq!(sink.tag(), "My_Tag");
        assert_eq!(sink.hostname(), None);

        // nohostname можно повторять (nginx не считает это дублем).
        let config =
            syslog_config("error_log syslog:server=127.0.0.1,nohostname,nohostname;").unwrap();
        let ErrorLogTarget::Syslog(sink) = &config.sites[0].locations[0]
            .reply
            .error_log
            .as_ref()
            .unwrap()
            .entries()[0]
            .target
        else {
            panic!("expected syslog error_log target");
        };
        assert_eq!(sink.hostname(), None);

        for (code, name) in SYSLOG_FACILITIES.iter().enumerate() {
            let config = syslog_config(&format!(
                "error_log syslog:server=127.0.0.1,facility={name};"
            ))
            .unwrap();
            let ErrorLogTarget::Syslog(sink) = &config.sites[0].locations[0]
                .reply
                .error_log
                .as_ref()
                .unwrap()
                .entries()[0]
                .target
            else {
                panic!("expected syslog error_log target");
            };
            assert_eq!(sink.facility(), code as u8, "{name}");
        }
        for (code, name) in SYSLOG_SEVERITIES.iter().enumerate() {
            let config = syslog_config(&format!(
                "error_log syslog:server=127.0.0.1,severity={name};"
            ))
            .unwrap();
            let ErrorLogTarget::Syslog(sink) = &config.sites[0].locations[0]
                .reply
                .error_log
                .as_ref()
                .unwrap()
                .entries()[0]
                .target
            else {
                panic!("expected syslog error_log target");
            };
            // severity= принимается и сохраняется в пире, но для error_log
            // nginx берёт severity из уровня события.
            assert_eq!(sink.severity(), code as u8, "{name}");
        }

        let dir = tempfile::tempdir().unwrap();
        let main = log_path(&dir.path().join("main-error.log"));
        let text = format!(
            r#"
            error_log "{main}" warn;
            events {{}}
            http {{
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    error_log syslog:server=127.0.0.1:1514;
                    error_log syslog:server=127.0.0.1:1515,tag=second debug;
                    location /inherit {{}}
                    location /own {{ error_log stderr info; }}
                    location /off {{ error_log off; }}
                }}
                server {{
                    listen 127.0.0.1:9;
                    root t;
                    error_log off;
                    location /bydefault {{}}
                }}
            }}
            "#
        );
        let config = text_config(&text).unwrap();
        let main_log = config.error_log.as_ref().unwrap();
        assert_eq!(main_log.entries().len(), 1);
        assert_eq!(main_log.entries()[0].level, LogLevel::Warn);
        assert!(matches!(
            main_log.entries()[0].target,
            ErrorLogTarget::File(_)
        ));

        let server_log = config.sites[0].reply.error_log.as_ref().unwrap();
        assert_eq!(server_log.entries().len(), 2);
        assert_eq!(server_log.entries()[0].level, LogLevel::Error);
        assert_eq!(server_log.entries()[1].level, LogLevel::Debug);
        let ErrorLogTarget::Syslog(first) = &server_log.entries()[0].target else {
            panic!("expected first syslog target");
        };
        let ErrorLogTarget::Syslog(second) = &server_log.entries()[1].target else {
            panic!("expected second syslog target");
        };
        assert_eq!(first.tag(), "nginx");
        assert_eq!(second.tag(), "second");
        // Собственные error_log server перекрывают унаследованный main, а не
        // дописываются к нему.
        assert!(server_log
            .entries()
            .iter()
            .all(|entry| matches!(entry.target, ErrorLogTarget::Syslog(_))));

        let inherited = config.sites[0].locations[0]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(inherited.entries().len(), 2);
        assert!(Arc::ptr_eq(
            match &inherited.entries()[0].target {
                ErrorLogTarget::Syslog(sink) => sink,
                other => panic!("expected syslog target, got {other:?}"),
            },
            first
        ));
        let own = config.sites[0].locations[1]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(own.entries().len(), 1);
        assert!(matches!(own.entries()[0].target, ErrorLogTarget::Stderr));
        assert_eq!(own.entries()[0].level, LogLevel::Info);
        let off = config.sites[0].locations[2]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(off.entries().len(), 1);
        assert!(matches!(off.entries()[0].target, ErrorLogTarget::Off));
        let bydefault = config.sites[1].locations[0]
            .reply
            .error_log
            .as_ref()
            .unwrap();
        assert_eq!(bydefault.entries().len(), 1);
        assert!(matches!(bydefault.entries()[0].target, ErrorLogTarget::Off));
    }

    #[test]
    fn error_log_syslog_rejects_invalid_parameters_buffering_and_extensions() {
        let long_tag = format!("error_log syslog:server=127.0.0.1,tag={};", "a".repeat(33));
        assert!(syslog_config(&long_tag)
            .unwrap_err()
            .to_string()
            .contains("32"));
        let max_tag = format!("error_log syslog:server=127.0.0.1,tag={};", "a".repeat(32));
        assert!(syslog_config(&max_tag).is_ok());

        for (directives, needle) in [
            ("error_log syslog:;", "syslog"),
            ("error_log syslog:server=127.0.0.1,;", "syslog"),
            ("error_log syslog:server=;", "syslog"),
            ("error_log syslog:facility=local0;", "syslog"),
            ("error_log syslog:server=127.0.0.1:0;", "syslog"),
            ("error_log syslog:server=127.0.0.1:65536;", "syslog"),
            ("error_log syslog:server=127.0.0.1:abc;", "syslog"),
            ("error_log syslog:server=127.0.0.1:+80;", "syslog"),
            ("error_log syslog:server=127.0.0.1/x;", "syslog"),
            ("error_log syslog:server=127.0.0.1?x;", "syslog"),
            ("error_log syslog:server=[::1;", "syslog"),
            ("error_log syslog:server=::1;", "syslog"),
            ("error_log syslog:server=tcp:127.0.0.1:514;", "syslog"),
            (
                "error_log syslog:server=127.0.0.1,server=127.0.0.1;",
                "duplicate",
            ),
            (
                "error_log syslog:server=127.0.0.1,facility=user,facility=mail;",
                "duplicate",
            ),
            (
                "error_log syslog:server=127.0.0.1,severity=info,severity=warn;",
                "duplicate",
            ),
            (
                "error_log syslog:server=127.0.0.1,tag=a,tag=b;",
                "duplicate",
            ),
            (
                "error_log syslog:server=127.0.0.1,facility=local8;",
                "facility",
            ),
            (
                "error_log syslog:server=127.0.0.1,facility=syslog;",
                "facility",
            ),
            (
                "error_log syslog:server=127.0.0.1,facility=LOCAL0;",
                "facility",
            ),
            ("error_log syslog:server=127.0.0.1,facility=;", "facility"),
            (
                "error_log syslog:server=127.0.0.1,severity=err;",
                "severity",
            ),
            (
                "error_log syslog:server=127.0.0.1,severity=warning;",
                "severity",
            ),
            (
                "error_log syslog:server=127.0.0.1,severity=INFO;",
                "severity",
            ),
            ("error_log syslog:server=127.0.0.1,severity=;", "severity"),
            ("error_log syslog:server=127.0.0.1,tag=bad-tag;", "tag"),
            ("error_log syslog:server=127.0.0.1,tag=tag.one;", "tag"),
            ("error_log syslog:server=127.0.0.1,tag=тег;", "tag"),
            ("error_log syslog:server=127.0.0.1,unknown=1;", "unknown"),
            ("error_log syslog:server=127.0.0.1,nofail;", "nofail"),
            ("error_log syslog:server=127.0.0.1,escape=json;", "escape"),
            (
                "error_log syslog:server=127.0.0.1,nohostname=1;",
                "nohostname",
            ),
            (
                "error_log syslog:server=127.0.0.1,tcp;",
                "unknown syslog parameter",
            ),
            // У error_log нет buffer/gzip/flush/if: после syslog-цели это
            // либо неизвестный уровень, либо лишний аргумент директивы.
            ("error_log syslog:server=127.0.0.1 buffer=1k;", "уровень"),
            ("error_log syslog:server=127.0.0.1 gzip;", "уровень"),
            (
                "error_log syslog:server=127.0.0.1 debug buffer=1k;",
                "цель и необязательный уровень",
            ),
            (
                "error_log syslog:server=127.0.0.1 debug gzip;",
                "цель и необязательный уровень",
            ),
            (
                "error_log syslog:server=127.0.0.1 debug flush=1s;",
                "цель и необязательный уровень",
            ),
            (
                "error_log syslog:server=127.0.0.1 debug if=$status;",
                "цель и необязательный уровень",
            ),
            // Все syslog-параметры — части одного токена через запятую;
            // пробел после server= превращает их в лишние аргументы error_log.
            (
                "error_log syslog:server=127.0.0.1:1514 facility=local5,nohostname,tag=nginx debug;",
                "цель и необязательный уровень",
            ),
            // nginx принимает только одно имя уровня, без warning и регистра.
            ("error_log syslog:server=127.0.0.1 warning;", "уровень"),
            ("error_log syslog:server=127.0.0.1 ERROR;", "уровень"),
            (
                "error_log syslog:server=127.0.0.1 info debug;",
                "цель и необязательный уровень",
            ),
        ] {
            let error = syslog_config(directives)
                .err()
                .unwrap_or_else(|| panic!("must be rejected: {directives}"))
                .to_string();
            assert!(
                error.contains(needle),
                "{directives}: want {needle:?} in {error:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn error_log_syslog_accepts_unix_datagram_path_at_parse() {
        let config =
            syslog_config("error_log syslog:server=unix:/tmp/nginr-error-test.sock,tag=unix;")
                .unwrap();
        let ErrorLogTarget::Syslog(sink) = &config.sites[0].locations[0]
            .reply
            .error_log
            .as_ref()
            .unwrap()
            .entries()[0]
            .target
        else {
            panic!("expected syslog error_log target");
        };
        assert_eq!(
            sink.server(),
            &SyslogServer::Unix(PathBuf::from("/tmp/nginr-error-test.sock"))
        );
        assert_eq!(sink.tag(), "unix");
    }

    #[cfg(not(unix))]
    #[test]
    fn error_log_syslog_unix_path_is_config_error_without_unix_domains() {
        let error = syslog_config("error_log syslog:server=unix:/tmp/nginr-error-test.sock;")
            .unwrap_err()
            .to_string();
        assert!(error.contains("syslog"), "{error}");
    }

    #[test]
    fn expires_and_gunzip_parse_inherit_and_override() {
        let config = text_config(
            r#"
            events {}
            http {
                expires 1h;
                gunzip on;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    expires modified +2d30m;
                    location /inherit {}
                    location /off { expires off; gunzip off; }
                    location /epoch { expires epoch; }
                    location /max { expires max; }
                    location /daily { expires @15h30m; }
                    location /neg { expires -1h; }
                    location /zero { expires 0; }
                    location /minute { expires 1M; }
                    location /units { expires 1y2M3w4d5h6m7s; }
                }
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location / {}
                    location /off { gunzip off; }
                    location /on { gunzip on; }
                }
            }
            "#,
        )
        .unwrap();
        let site = &config.sites[0];
        assert_eq!(site.reply.expires, Expires::Modified(174_600));
        assert!(site.reply.gzip.gunzip);
        let expires = |path: &str| {
            site.locations
                .iter()
                .find(|loc| matches!(&loc.kind, LocationKind::Prefix { path: p, .. } if p == path))
                .unwrap()
                .reply
                .expires
        };
        let gunzip = |path: &str| {
            site.locations
                .iter()
                .find(|loc| matches!(&loc.kind, LocationKind::Prefix { path: p, .. } if p == path))
                .unwrap()
                .reply
                .gzip
                .gunzip
        };
        assert_eq!(expires("/inherit"), Expires::Modified(174_600));
        assert!(gunzip("/inherit"));
        assert_eq!(expires("/off"), Expires::Off);
        assert!(!gunzip("/off"));
        assert_eq!(expires("/epoch"), Expires::Epoch);
        assert_eq!(expires("/max"), Expires::Max);
        assert_eq!(expires("/daily"), Expires::Daily(55_800));
        assert_eq!(expires("/neg"), Expires::Access(-3_600));
        assert_eq!(expires("/zero"), Expires::Access(0));
        assert_eq!(expires("/minute"), Expires::Access(2_592_000));
        assert_eq!(expires("/units"), Expires::Access(38_898_367));

        let site = &config.sites[1];
        assert_eq!(site.reply.expires, Expires::Access(3_600));
        assert!(site.reply.gzip.gunzip);
        assert_eq!(site.locations[0].reply.expires, Expires::Access(3_600));
        assert!(!site.locations[1].reply.gzip.gunzip);
        assert!(site.locations[2].reply.gzip.gunzip);
    }

    #[test]
    fn expires_time_grammar_matches_nginx() {
        assert_eq!(parse_expires_seconds("0"), Some(0));
        assert_eq!(parse_expires_seconds("1h30"), Some(3_630));
        // nginx разрешает единицу без числа перед ней, если позже есть цифры.
        assert_eq!(parse_expires_seconds("h30m"), Some(1_800));
        assert_eq!(parse_expires_seconds("1h30m15s"), Some(5_415));
        assert_eq!(parse_expires_seconds("1y2M3w4d5h6m7s"), Some(38_898_367));
        for bad in [
            "", "m", "1ms", "30m1h", "1h2h", "1H", "1d2M", "1.5h", " 1h", "1h ", "--1h",
        ] {
            assert_eq!(parse_expires_seconds(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn expires_and_gunzip_reject_invalid_values_and_contexts() {
        let one = |directive: &str| {
            format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {directive} }} }} }}"
            )
        };
        let error = |directive: &str| text_config(&one(directive)).unwrap_err().to_string();
        for directive in [
            "expires;",
            "expires 1h 2h;",
            "expires modified;",
            "expires modified epoch;",
            "expires modified max;",
            "expires modified off;",
            "expires modified @1h;",
            "expires @25h;",
            "expires 1ms;",
            "expires bogus;",
            "expires +;",
            "expires 1h; expires 2h;",
            "gunzip;",
            "gunzip maybe;",
            "gunzip on off;",
            "gunzip on; gunzip off;",
        ] {
            let message = error(directive);
            assert!(
                message.contains("expires")
                    || message.contains("gunzip")
                    || message.contains("аргумент"),
                "{directive} -> {message}"
            );
        }
        assert!(error("expires 1h; expires 2h;").contains("повторяется"));
        assert!(error("gunzip on; gunzip off;").contains("повторяется"));

        for scope in ["events", "stream"] {
            let text = if scope == "events" {
                "events { expires 1h; } http {}".to_string()
            } else {
                "events {} http {} stream { server { listen 127.0.0.1:9; expires 1h; } }"
                    .to_string()
            };
            let message = text_config(&text).unwrap_err().to_string();
            assert!(
                message.contains("expires") && message.contains("не в этом блоке"),
                "{message}"
            );
            let text = text.replace("expires 1h;", "gunzip on;");
            let message = text_config(&text).unwrap_err().to_string();
            assert!(
                message.contains("gunzip") && message.contains("не в этом блоке"),
                "{message}"
            );
        }
    }

    fn proxy_tls_config(location: &str) -> Result<Config, ConfigError> {
        text_config(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ {location} }} }} }}"
        ))
    }

    #[test]
    fn proxy_ssl_defaults_and_logical_names_are_preserved() {
        let config = text_config(
            "events {} http { server { listen 127.0.0.1:9; \
             location /a { proxy_pass https://127.0.0.1:8443; } \
             location /b { proxy_pass https://localhost:9443; } \
             location /c { proxy_pass https://127.0.0.1; } \
             location /d { proxy_pass https://[::1]:9443; } } }",
        )
        .unwrap();
        let locations = &config.sites[0].locations;
        let a = locations[0].proxy.as_ref().unwrap();
        let ta = a.tls.as_ref().expect("https profile");
        assert!(ta.verify, "verify on by default (safe nginr default)");
        assert!(!ta.config.enable_sni, "SNI off by default");
        assert_eq!(ta.config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        assert_eq!(ta.name_label, "127.0.0.1");
        assert_eq!(a.host_label, "127.0.0.1:8443");
        assert!(matches!(a.target, Target::Addr(addr) if addr.port() == 8443));

        let b = locations[1].proxy.as_ref().unwrap();
        let tb = b.tls.as_ref().unwrap();
        assert_eq!(
            tb.name_label, "localhost",
            "logical host survives resolution"
        );
        assert_eq!(b.host_label, "localhost:9443");
        assert!(matches!(b.target, Target::Addr(addr) if addr.port() == 9443));

        let c = locations[2].proxy.as_ref().unwrap();
        let tc = c.tls.as_ref().unwrap();
        assert!(
            matches!(c.target, Target::Addr(addr) if addr.port() == 443),
            "default https port is 443"
        );
        assert_eq!(tc.name_label, "127.0.0.1");
        assert_eq!(c.host_label, "127.0.0.1");

        let d = locations[3].proxy.as_ref().unwrap();
        let td = d.tls.as_ref().unwrap();
        assert_eq!(td.name_label, "::1");
        assert_eq!(d.host_label, "[::1]:9443");
        assert!(matches!(d.target, Target::Addr(addr) if addr.port() == 9443));
    }

    #[test]
    fn proxy_ssl_upstream_group_uses_group_name_and_keeps_server_port() {
        let config = text_config(
            "events {} http { \
             upstream backend { server 127.0.0.1:8443; } \
             upstream plain { server 127.0.0.1; } \
             server { listen 127.0.0.1:9; \
             location /a { proxy_pass https://backend; } \
             location /b { proxy_pass https://plain; } } }",
        )
        .unwrap();
        let locations = &config.sites[0].locations;
        let a = locations[0].proxy.as_ref().unwrap();
        let ta = a.tls.as_ref().unwrap();
        assert_eq!(
            ta.name_label, "backend",
            "upstream group name is the TLS name"
        );
        assert_eq!(a.host_label, "backend", "$proxy_host = upstream group name");
        match &a.target {
            Target::Group(group) => {
                assert_eq!(
                    group.live_addrs(),
                    vec!["127.0.0.1:8443".parse::<SocketAddr>().unwrap()]
                );
            }
            other => panic!("ожидалась группа, получено {other:?}"),
        }
        let b = locations[1].proxy.as_ref().unwrap();
        let tb = b.tls.as_ref().unwrap();
        assert_eq!(tb.name_label, "plain");
        assert_eq!(b.host_label, "plain");
        match &b.target {
            Target::Group(group) => {
                assert_eq!(
                    group.live_addrs(),
                    vec!["127.0.0.1:80".parse::<SocketAddr>().unwrap()],
                    "https://u does not change the port set by upstream server"
                );
            }
            other => panic!("ожидалась группа, получено {other:?}"),
        }
    }

    #[test]
    fn proxy_ssl_directives_inherit_and_override() {
        let config = text_config(
            "events {} http { \
             proxy_ssl_server_name on; \
             proxy_ssl_name http-level.test; \
             proxy_ssl_session_reuse off; \
             server { listen 127.0.0.1:9; \
             proxy_ssl_name server-level.test; \
             location /a { proxy_pass https://127.0.0.1:1; } \
             location /b { proxy_ssl_server_name off; proxy_ssl_name loc.test; proxy_pass https://127.0.0.1:2; } \
             location /c { proxy_ssl_session_reuse on; proxy_ssl_name http-level.test; proxy_pass https://127.0.0.1:3; } \
             location /d { proxy_ssl_verify off; proxy_pass https://127.0.0.1:4; } } }",
        )
        .unwrap();
        let locations = &config.sites[0].locations;
        let a = locations[0].proxy.as_ref().unwrap();
        let ta = a.tls.as_ref().unwrap();
        assert_eq!(ta.name_label, "server-level.test", "server overrides http");
        assert!(ta.config.enable_sni, "inherited from http");
        let disabled = format!("{:?}", ta.config.resumption);

        let b = locations[1].proxy.as_ref().unwrap();
        let tb = b.tls.as_ref().unwrap();
        assert_eq!(tb.name_label, "loc.test");
        assert!(!tb.config.enable_sni, "location overrides http");
        assert_ne!(
            ta.id, tb.id,
            "each location profile is assembled separately"
        );

        let c = locations[2].proxy.as_ref().unwrap();
        let tc = c.tls.as_ref().unwrap();
        assert_eq!(tc.name_label, "http-level.test");
        assert_ne!(
            disabled,
            format!("{:?}", tc.config.resumption),
            "proxy_ssl_session_reuse on differs from inherited off"
        );

        let d = locations[3].proxy.as_ref().unwrap();
        assert!(!d.tls.as_ref().unwrap().verify);
        assert!(
            config
                .warnings
                .iter()
                .any(|w| w.contains("proxy_ssl_verify off")),
            "{:?}",
            config.warnings
        );
    }

    #[test]
    fn proxy_ssl_rejects_bad_values_contexts_duplicates_and_unsupported() {
        let cases: &[(&str, &str)] = &[
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_verify maybe; } } }",
                "proxy_ssl_verify",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_verify on; proxy_ssl_verify on; } } }",
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_name host:443; } } }",
                "proxy_ssl_name",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_name $host; } } }",
                "proxy_ssl_name",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_name 'https://x/y'; } } }",
                "proxy_ssl_name",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_protocols TLSv1.1; } } }",
                "ниже 1.2",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_protocols TLSv1.4; } } }",
                "proxy_ssl_protocols",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_verify_depth 1; } } }",
                "proxy_ssl_verify_depth",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_ciphers DEFAULT; } } }",
                "proxy_ssl_ciphers",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_crl crl.pem; } } }",
                "proxy_ssl_crl",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_password_file pass; } } }",
                "proxy_ssl_password_file",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_conf_command Options; } } }",
                "proxy_ssl_conf_command",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_certificate_cache max=1; } } }",
                "proxy_ssl_certificate_cache",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_key_log keys.log; } } }",
                "proxy_ssl_key_log",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_bogus on; } } }",
                "proxy_ssl_bogus",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_trusted_certificate no-such-ca.pem; } } }",
                "proxy_ssl_trusted_certificate",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_verify off; proxy_ssl_trusted_certificate any.pem; } } }",
                "proxy_ssl_trusted_certificate",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_certificate cert.pem; } } }",
                "proxy_ssl_certificate_key",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_certificate_key key.pem; } } }",
                "proxy_ssl_certificate_key",
            ),
            (
                "http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; proxy_ssl_trusted_certificate $file; } } }",
                "proxy_ssl_trusted_certificate",
            ),
            (
                "proxy_ssl_verify on; events {} http { server { listen 127.0.0.1:9; } }",
                "не в этом блоке",
            ),
        ];
        for (text, needle) in cases {
            let err = text_config(text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn proxy_ssl_verify_off_is_explicit_and_warned() {
        let config =
            proxy_tls_config("proxy_ssl_verify off; proxy_pass https://127.0.0.1:1;").unwrap();
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let tls = proxy.tls.as_ref().unwrap();
        assert!(!tls.verify);
        assert_eq!(
            config
                .warnings
                .iter()
                .filter(|warning| warning.contains("proxy_ssl_verify off"))
                .count(),
            1,
            "{:?}",
            config.warnings
        );
        let config = proxy_tls_config("proxy_pass https://127.0.0.1:1;").unwrap();
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        assert!(proxy.tls.as_ref().unwrap().verify, "secure default");
        assert!(config.warnings.is_empty(), "{:?}", config.warnings);
    }

    fn write_self_signed(dir: &Path) -> (PathBuf, PathBuf) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let cert_path = dir.join("cert.pem");
        let key_path = dir.join("key.pem");
        std::fs::write(&cert_path, cert.pem()).unwrap();
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        (cert_path, key_path)
    }

    fn write_nginx(dir: &Path, text: &str) -> PathBuf {
        let path = dir.join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        path
    }

    fn server_cert_text(cert: &Path, key: &Path) -> String {
        let cert = cert.to_string_lossy().replace('\\', "/");
        let key = key.to_string_lossy().replace('\\', "/");
        format!("ssl_certificate \"{cert}\"; ssl_certificate_key \"{key}\";")
    }

    #[test]
    fn ssl_stapling_file_reads_bytes_and_rejects_bad_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ocsp.der");
        std::fs::write(&path, [1, 2, 3]).unwrap();
        let shown = path.to_string_lossy().replace('\\', "/");
        let text = format!(
            "http {{ ssl_stapling_file \"{shown}\"; server {{ listen 127.0.0.1:9; root t; }} }}"
        );
        assert!(text_config(&text).is_ok(), "{text}");

        let empty = dir.path().join("empty.der");
        std::fs::write(&empty, []).unwrap();
        let huge = dir.path().join("huge.der");
        std::fs::write(&huge, vec![0u8; 65537]).unwrap();
        let missing = dir.path().join("missing.der");
        let cases = [
            format!(
                "http {{ ssl_stapling_file \"{}\"; server {{ listen 127.0.0.1:9; root t; }} }}",
                empty.to_string_lossy().replace('\\', "/")
            ),
            format!(
                "http {{ ssl_stapling_file \"{}\"; server {{ listen 127.0.0.1:9; root t; }} }}",
                missing.to_string_lossy().replace('\\', "/")
            ),
            "http { ssl_stapling_file $file; server { listen 127.0.0.1:9; root t; } }".to_string(),
            format!(
                "http {{ ssl_stapling_file \"{shown}\"; ssl_stapling_file \"{shown}\"; server {{ listen 127.0.0.1:9; root t; }} }}"
            ),
            format!(
                "http {{ ssl_stapling_file \"{}\"; server {{ listen 127.0.0.1:9; root t; }} }}",
                huge.to_string_lossy().replace('\\', "/")
            ),
        ];
        for text in cases {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains("ssl_stapling_file"), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_stapling_on_off_inherits_and_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        let files = server_cert_text(&cert, &key);
        let default = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        let config = text_config(&default).unwrap();
        assert_eq!(
            config.tls.as_ref().unwrap().slots.fallback_ocsp(),
            None,
            "default off"
        );

        let inherit = format!(
            "http {{ ssl_stapling on; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&inherit).is_ok(), "{inherit}");

        let override_off = format!(
            "http {{ ssl_stapling on; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_stapling off; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&override_off).is_ok(), "{override_off}");

        let explicit_off = format!(
            "http {{ ssl_stapling off; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&explicit_off).is_ok(), "{explicit_off}");

        for (text, needle) in [
            (
                "http { ssl_stapling on; ssl_stapling off; server { listen 127.0.0.1:9; root t; } }"
                    .to_string(),
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_stapling maybe; } }"
                    .to_string(),
                "on или off",
            ),
            (
                "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_stapling on; } }"
                    .to_string(),
                "ssl_stapling",
            ),
        ] {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_stapling_verify_inherits_and_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        let files = server_cert_text(&cert, &key);
        let staple = dir.path().join("staple.der");
        std::fs::write(&staple, [1, 2, 3, 4]).unwrap();
        let staple_shown = staple.to_string_lossy().replace('\\', "/");

        let default = format!(
            "http {{ ssl_stapling_file \"{staple_shown}\"; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        let config = text_config(&default).unwrap();
        assert_eq!(
            config.tls.as_ref().unwrap().slots.fallback_ocsp(),
            Some(vec![1, 2, 3, 4]),
            "default verify off"
        );

        let inherit_on = format!(
            "http {{ ssl_stapling_verify on; ssl_stapling_file \"{staple_shown}\"; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        let config = text_config(&inherit_on).unwrap();
        assert_eq!(
            config.tls.as_ref().unwrap().slots.fallback_ocsp(),
            None,
            "http verify on наследуется"
        );

        let server_off = format!(
            "http {{ ssl_stapling_verify on; ssl_stapling_file \"{staple_shown}\"; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_stapling_verify off; {files} root \"/\"; }} }}"
        );
        let config = text_config(&server_off).unwrap();
        assert_eq!(
            config.tls.as_ref().unwrap().slots.fallback_ocsp(),
            Some(vec![1, 2, 3, 4]),
            "server перекрывает verify"
        );

        let verify_only = format!(
            "http {{ ssl_stapling_verify on; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        let config = text_config(&verify_only).unwrap();
        assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);

        for (text, needle) in [
            (
                "http { ssl_stapling_verify on; ssl_stapling_verify off; server { listen 127.0.0.1:9; root t; } }"
                    .to_string(),
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_stapling_verify maybe; } }"
                    .to_string(),
                "on или off",
            ),
            (
                "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_stapling_verify on; } }"
                    .to_string(),
                "ssl_stapling_verify",
            ),
        ] {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_stapling_responder_inherits_and_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        let files = server_cert_text(&cert, &key);

        let inherit = format!(
            "http {{ ssl_stapling_responder http://127.0.0.1/; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&inherit).is_ok(), "{inherit}");

        let unused = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} ssl_stapling_responder http://127.0.0.1/; root \"/\"; }} }}"
        );
        assert!(text_config(&unused).is_ok(), "{unused}");

        let server_override = format!(
            "http {{ ssl_stapling_responder http://127.0.0.1/; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_stapling_responder http://127.0.0.1:9/; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&server_override).is_ok(), "{server_override}");

        for (text, needle) in [
            (
                "http { ssl_stapling_responder http://127.0.0.1/; ssl_stapling_responder http://127.0.0.1:9/; server { listen 127.0.0.1:9; root t; } }"
                    .to_string(),
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_stapling_responder https://127.0.0.1/; } }"
                    .to_string(),
                "ssl_stapling_responder",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_stapling_responder http:///; } }"
                    .to_string(),
                "ssl_stapling_responder",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_stapling_responder ftp://127.0.0.1/; } }"
                    .to_string(),
                "ssl_stapling_responder",
            ),
            (
                "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_stapling_responder http://127.0.0.1/; } }"
                    .to_string(),
                "ssl_stapling_responder",
            ),
        ] {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_ocsp_inherits_and_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        let files = server_cert_text(&cert, &key);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ocsp-ca.example".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let ca_shown = ca_path.to_string_lossy().replace('\\', "/");
        let mtls = format!("ssl_client_certificate \"{ca_shown}\"; ssl_verify_client on;");

        let default = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&default).is_ok(), "{default}");

        let inherit_on = format!(
            "http {{ ssl_ocsp on; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} {mtls} root \"/\"; }} }}"
        );
        assert!(text_config(&inherit_on).is_ok(), "{inherit_on}");

        let inherit_leaf = format!(
            "http {{ ssl_ocsp leaf; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} {mtls} root \"/\"; }} }}"
        );
        assert!(text_config(&inherit_leaf).is_ok(), "{inherit_leaf}");

        let server_off = format!(
            "http {{ ssl_ocsp on; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_ocsp off; {files} {mtls} root \"/\"; }} }}"
        );
        assert!(text_config(&server_off).is_ok(), "{server_off}");

        let explicit_leaf = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_ocsp leaf; {files} {mtls} root \"/\"; }} }}"
        );
        assert!(text_config(&explicit_leaf).is_ok(), "{explicit_leaf}");

        for (text, needle) in [
            (
                "http { ssl_ocsp on; ssl_ocsp off; server { listen 127.0.0.1:9; root t; } }"
                    .to_string(),
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp maybe; } }"
                    .to_string(),
                "ssl_ocsp",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp on; } }"
                    .to_string(),
                "ssl_ocsp без ssl_verify_client on|optional",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp leaf; } }"
                    .to_string(),
                "ssl_ocsp без ssl_verify_client on|optional",
            ),
            (
                "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_ocsp on; } }"
                    .to_string(),
                "ssl_ocsp",
            ),
        ] {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_ocsp_responder_inherits_and_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        let files = server_cert_text(&cert, &key);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ocsp-resp-ca.example".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let ca_shown = ca_path.to_string_lossy().replace('\\', "/");
        let mtls = format!("ssl_client_certificate \"{ca_shown}\"; ssl_verify_client on;");

        let inherit = format!(
            "http {{ ssl_ocsp_responder http://127.0.0.1/; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} {mtls} ssl_ocsp leaf; root \"/\"; }} }}"
        );
        assert!(text_config(&inherit).is_ok(), "{inherit}");

        let unused = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} ssl_ocsp_responder http://127.0.0.1/; root \"/\"; }} }}"
        );
        assert!(text_config(&unused).is_ok(), "{unused}");

        let server_override = format!(
            "http {{ ssl_ocsp_responder http://127.0.0.1/; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_ocsp_responder http://127.0.0.1:9/; {files} {mtls} ssl_ocsp leaf; root \"/\"; }} }}"
        );
        assert!(text_config(&server_override).is_ok(), "{server_override}");

        for (text, needle) in [
            (
                "http { ssl_ocsp_responder http://127.0.0.1/; ssl_ocsp_responder http://127.0.0.1:9/; server { listen 127.0.0.1:9; root t; } }"
                    .to_string(),
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_responder https://127.0.0.1/; } }"
                    .to_string(),
                "ssl_ocsp_responder",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_responder http:///; } }"
                    .to_string(),
                "ssl_ocsp_responder",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_responder ftp://127.0.0.1/; } }"
                    .to_string(),
                "ssl_ocsp_responder",
            ),
            (
                "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_ocsp_responder http://127.0.0.1/; } }"
                    .to_string(),
                "ssl_ocsp_responder",
            ),
        ] {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_ocsp_cache_inherits_and_rejects_bad_values() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        let files = server_cert_text(&cert, &key);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["ocsp-cache-ca.example".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let ca_shown = ca_path.to_string_lossy().replace('\\', "/");
        let mtls = format!("ssl_client_certificate \"{ca_shown}\"; ssl_verify_client on;");

        let default = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} root \"/\"; }} }}"
        );
        assert!(text_config(&default).is_ok(), "{default}");

        let inherit = format!(
            "http {{ ssl_ocsp_cache shared:OCSP:1m; server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} {mtls} ssl_ocsp leaf; root \"/\"; }} }}"
        );
        assert!(text_config(&inherit).is_ok(), "{inherit}");

        let unused = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; {files} ssl_ocsp_cache shared:OCSP:1m; root \"/\"; }} }}"
        );
        assert!(text_config(&unused).is_ok(), "{unused}");

        let server_override = format!(
            "http {{ ssl_ocsp_cache shared:OCSP:1m; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_ocsp_cache off; {files} {mtls} ssl_ocsp leaf; root \"/\"; }} }}"
        );
        assert!(text_config(&server_override).is_ok(), "{server_override}");

        let same_zone = format!(
            "http {{ server {{ listen 127.0.0.1:9 ssl; server_name a; {files} ssl_ocsp_cache shared:OCSP:1m; root \"/\"; }} server {{ listen 127.0.0.1:10 ssl; server_name b; {files} ssl_ocsp_cache shared:OCSP:1m; root \"/\"; }} }}"
        );
        assert!(text_config(&same_zone).is_ok(), "{same_zone}");

        for (text, needle) in [
            (
                "http { ssl_ocsp_cache off; ssl_ocsp_cache shared:OCSP:1m; server { listen 127.0.0.1:9; root t; } }"
                    .to_string(),
                "повторяется",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_cache builtin; } }"
                    .to_string(),
                "ssl_ocsp_cache",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_cache none; } }"
                    .to_string(),
                "ssl_ocsp_cache",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_cache shared:OCSP; } }"
                    .to_string(),
                "shared:name:size",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_cache shared::1m; } }"
                    .to_string(),
                "имя зоны",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_cache shared:OCSP:0; } }"
                    .to_string(),
                "> 0",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_ocsp_cache maybe; } }"
                    .to_string(),
                "ssl_ocsp_cache",
            ),
            (
                format!(
                    "http {{ server {{ listen 127.0.0.1:9 ssl; server_name a; {files} ssl_ocsp_cache shared:OCSP:1m; root \"/\"; }} server {{ listen 127.0.0.1:10 ssl; server_name b; {files} ssl_ocsp_cache shared:OCSP:2m; root \"/\"; }} }}"
                ),
                "разным размером",
            ),
            (
                format!(
                    "http {{ server {{ listen 127.0.0.1:9 ssl; server_name a; {files} ssl_ocsp_cache shared:OCSPA:1m; root \"/\"; }} server {{ listen 127.0.0.1:9 ssl; server_name b; {files} ssl_ocsp_cache shared:OCSPB:1m; root \"/\"; }} }}"
                ),
                "ssl_ocsp_cache различается на одном адресе",
            ),
            (
                "events {} mail { server { listen 127.0.0.1:9; protocol smtp; ssl_ocsp_cache shared:OCSP:1m; } }"
                    .to_string(),
                "ssl_ocsp_cache",
            ),
        ] {
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_allowlists_reject_selectors_unknown_and_unsupported() {
        let cases: &[(&str, &str)] = &[
            (
                "ssl_ciphers HIGH:!aNULL:!MD5;",
                "неизвестный или неподдерживаемый набор",
            ),
            ("ssl_ciphers DEFAULT;", "допустимы только точные TLS1.2-имена"),
            (
                "ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:UNKNOWN;",
                "UNKNOWN",
            ),
            ("ssl_ciphers DHE-RSA-AES128-GCM-SHA256;", "не осталось ни одного"),
            ("ssl_ciphers '';", "ssl_ciphers пуст"),
            ("ssl_ciphers ECDHE-ECDSA-CHACHA20-POLY1305-SHA256;", "неизвестный"),
            ("ssl_ecdh_curve secp521r1;", "ssl_ecdh_curve"),
            ("ssl_ecdh_curve X448;", "ssl_ecdh_curve"),
            ("ssl_ecdh_curve brainpoolP256r1;", "ssl_ecdh_curve"),
            ("ssl_ecdh_curve auto:X25519;", "auto"),
            ("ssl_verify_client optional_no_ca;", "optional_no_ca"),
            ("ssl_verify_client maybe;", "ssl_verify_client"),
            ("ssl_dhparam dh.pem;", "ssl_dhparam: есть в nginx, у нас пока нет"),
            ("ssl_verify_depth 1;", "ssl_verify_depth: есть в nginx, у нас пока нет"),
            ("ssl_session_ticket_key ticket.key;", "ssl_session_ticket_key: есть в nginx, у нас пока нет"),
            ("ssl_conf_command Options;", "ssl_conf_command: есть в nginx, у нас пока нет"),
            ("ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384;", "повторяется"),
            ("ssl_session_cache builtin:10 shared:SSL:1m;", "ssl_session_cache"),
            ("ssl_session_cache shared:SSL;", "shared:name:size"),
            ("ssl_session_cache shared::1m;", "имя зоны"),
            ("ssl_session_cache builtin:0;", "> 0"),
            ("ssl_session_cache builtin:not-a-number;", "builtin:N"),
            ("ssl_session_timeout 600ms;", "от 1s до 30d"),
            ("ssl_session_timeout 31d;", "от 1s до 30d"),
            (
                "ssl_trusted_certificate ca.pem; ssl_verify_client off;",
                "ssl_trusted_certificate",
            ),
            ("ssl_crl crl.pem; ssl_verify_client off;", "ssl_crl"),
        ];
        for (directive, needle) in cases {
            // Для ошибок парсера/check_ssl файлы сертификата ещё не читаются.
            let text = format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; {directive} }} }}"
            );
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains(needle), "{directive} -> {err}");
        }
        for text in [
            "http { server { listen 127.0.0.1:9; location / { ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; } } }",
            "http { server { listen 127.0.0.1:9; location / { ssl_session_cache none; } } }",
        ] {
            let err = text_config(text).unwrap_err().to_string();
            assert!(err.contains("не в этом блоке"), "{text} -> {err}");
        }

        // Дубликат точного имени внутри списка не ошибка: он схлопывается.
        let config = text_config(
            "http { ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES128-GCM-SHA256; server { listen 127.0.0.1:9; root \"/\"; } }",
        );
        assert!(config.is_ok(), "{config:?}");

        for (text, needle) in [
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_session_cache off; ssl_session_tickets on; } }",
                "несовместим",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_session_cache none; ssl_session_timeout 5m; } }",
                "несовместим",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_verify_client optional; } }",
                "без ssl_client_certificate или ssl_trusted_certificate",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate c.pem; ssl_certificate_key k.pem; ssl_client_certificate ca.pem; } }",
                "без ssl_verify_client on|optional",
            ),
            (
                "http { ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; server { listen 127.0.0.1:9; ssl_protocols TLSv1.2; } }",
                "ssl-директива без listen ssl",
            ),
        ] {
            let err = text_config(text).unwrap_err().to_string();
            assert!(err.contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn ssl_http_inheritance_warns_for_dhe_and_allows_server_override() {
        let dir = tempfile::tempdir().unwrap();
        let (cert, key) = write_self_signed(dir.path());
        // http-level cert/key тоже наследуются.
        let cert_files = server_cert_text(&cert, &key);
        let text = format!(
            r#"
            events {{}}
            http {{
                {cert_files}
                ssl_protocols TLSv1.2 TLSv1.3;
                ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305;
                ssl_prefer_server_ciphers on;
                ssl_ecdh_curve prime256v1:X25519;
                ssl_session_cache builtin:8;
                ssl_session_timeout 1d;
                ssl_session_tickets off;
                server {{
                    listen 127.0.0.1:0 ssl;
                    server_name localhost;
                    root "/";
                }}
                server {{
                    listen 127.0.0.1:1 ssl;
                    server_name override.test;
                    root "/";
                    ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256;
                    ssl_prefer_server_ciphers off;
                    ssl_ecdh_curve auto;
                }}
            }}
            "#
        );
        let path = write_nginx(dir.path(), &text);
        let config = load(&path).unwrap();
        assert!(
            config
                .warnings
                .iter()
                .any(|warning| warning.contains("DHE-RSA-AES128-GCM-SHA256")),
            "{:?}",
            config.warnings
        );
        let inherited = config.tls.as_ref().unwrap();
        assert!(inherited.ignore_client_order);
        assert_eq!(inherited.provider.cipher_suites.len(), 9);
        let group_names = |setup: &crate::tls::TlsSetup| {
            setup
                .provider
                .kx_groups
                .iter()
                .map(|group| group.name())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            group_names(inherited),
            vec![rustls::NamedGroup::X25519, rustls::NamedGroup::secp256r1]
        );
        let overridden = config.others[0].tls.as_ref().unwrap();
        assert!(!overridden.ignore_client_order);
        assert_eq!(
            overridden
                .provider
                .cipher_suites
                .iter()
                .map(|suite| suite.suite())
                .collect::<Vec<_>>(),
            vec![
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384,
                rustls::CipherSuite::TLS13_AES_128_GCM_SHA256,
                rustls::CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ]
        );
        assert_eq!(
            group_names(overridden),
            vec![
                rustls::NamedGroup::secp384r1,
                rustls::NamedGroup::X25519,
                rustls::NamedGroup::secp256r1,
            ]
        );
    }

    fn config_with_location(location: &str) -> Result<Config, ConfigError> {
        text_config(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; {location} }} }}"
        ))
    }

    #[test]
    fn limit_except_parses_methods_and_stays_location_only() {
        let config = config_with_location(
            "location /a { limit_except get HEAD { deny all; } } location /b { }",
        )
        .unwrap();
        let a = &config.sites[0].locations[0];
        let limit = a.access.limit_except.as_ref().expect("limit_except");
        assert!(limit.methods.contains("GET"));
        assert!(limit.methods.contains("HEAD"));
        assert!(!limit.methods.contains("POST"));
        assert_eq!(limit.rules.len(), 1);
        assert!(!limit.rules[0].allow);
        assert_eq!(limit.rules[0].target, AccessTarget::All);
        assert!(config.sites[0].locations[1].access.limit_except.is_none());

        let http = text_config(
            "events {} http { limit_except GET { deny all; } server { listen 127.0.0.1:9; root t; location / {} } }",
        )
        .unwrap_err();
        assert!(http.to_string().contains("не в этом блоке"), "{http}");
        let server = text_config(
            "events {} http { server { listen 127.0.0.1:9; root t; limit_except GET { deny all; } location / {} } }",
        )
        .unwrap_err();
        assert!(server.to_string().contains("не в этом блоке"), "{server}");
    }

    #[test]
    fn limit_except_rejects_bad_methods_blocks_and_directives() {
        for (text, needle) in [
            (
                "location / { limit_except { deny all; } }",
                "нужен хотя бы один метод",
            ),
            (
                "location / { limit_except GET BREW { deny all; } }",
                "неизвестный метод",
            ),
            (
                "location / { limit_except all { deny all; } }",
                "неизвестный метод",
            ),
            (
                "location / { limit_except TRACE { deny all; } }",
                "неизвестный метод",
            ),
            (
                "location / { limit_except GET { satisfy any; } }",
                "не принимается",
            ),
            (
                "location / { limit_except GET { auth_request /auth; } }",
                "не принимается",
            ),
            (
                "location / { limit_except GET { proxy_pass http://127.0.0.1:9; } }",
                "не принимается",
            ),
            (
                "location / { limit_except GET { internal; } }",
                "не принимается",
            ),
            (
                "location / { limit_except GET { deny all; } limit_except POST { deny all; } }",
                "повторяется",
            ),
        ] {
            let err = config_with_location(text).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} => {err}");
        }
    }

    #[test]
    fn limit_except_empty_block_and_duplicate_methods_are_accepted() {
        let config =
            config_with_location("deny all; location /a { limit_except GET GET get { } }").unwrap();
        let limit = config.sites[0].locations[0]
            .access
            .limit_except
            .as_ref()
            .expect("limit_except");
        assert!(limit.methods.contains("GET"));
        assert!(limit.methods.contains("HEAD"));
        // Пустой блок не очищает внешние allow/deny: nginx наследует их,
        // если во вложенном блоке нет собственных правил.
        assert_eq!(limit.rules.len(), 1);
        assert!(!limit.rules[0].allow);
        assert!(!config.sites[0].locations[0].access.rules.is_empty());
    }

    #[test]
    fn limit_except_merges_allow_deny_and_basic_auth_like_nginx() {
        let dir = tempfile::tempdir().unwrap();
        let outer = dir.path().join("outer.htpasswd");
        let inner = dir.path().join("inner.htpasswd");
        std::fs::write(&outer, "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").unwrap();
        std::fs::write(&inner, "bob:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").unwrap();
        let outer_text = outer.display().to_string().replace('\\', "/");
        let inner_text = inner.display().to_string().replace('\\', "/");
        let config = config_with_location(&format!(
            r#"
            location /outer {{
                auth_basic "outer realm";
                auth_basic_user_file "{outer_text}";
                limit_except GET {{ }}
            }}
            location /override {{
                auth_basic "outer realm";
                auth_basic_user_file "{outer_text}";
                limit_except GET {{ auth_basic "inner realm"; }}
            }}
            location /off {{
                auth_basic "outer realm";
                auth_basic_user_file "{outer_text}";
                limit_except GET {{ auth_basic off; }}
            }}
            location /users {{
                auth_basic "outer realm";
                auth_basic_user_file "{outer_text}";
                limit_except GET {{ auth_basic_user_file "{inner_text}"; }}
            }}
            location /own {{
                limit_except GET {{
                    auth_basic "own realm";
                    auth_basic_user_file "{inner_text}";
                }}
            }}
            location /replace {{
                deny all;
                limit_except GET {{ allow all; }}
            }}
            "#
        ))
        .unwrap();
        let locations = &config.sites[0].locations;
        let limit = |index: usize| {
            locations[index]
                .access
                .limit_except
                .as_ref()
                .expect("limit_except")
        };
        let names = |basic: &crate::access::BasicAuth| {
            basic
                .users
                .iter()
                .map(|user| user.name.clone())
                .collect::<Vec<_>>()
        };

        let inherited = limit(0);
        let outer_basic = locations[0].access.basic.as_ref().unwrap();
        assert_eq!(inherited.basic.as_ref().unwrap().realm, "outer realm");
        assert_eq!(names(inherited.basic.as_ref().unwrap()), vec!["alice"]);
        assert_eq!(names(outer_basic), vec!["alice"]);
        assert!(
            inherited.rules.is_empty(),
            "пустой блок наследует внешние правила"
        );
        assert_eq!(limit(1).basic.as_ref().unwrap().realm, "inner realm");
        assert_eq!(names(limit(1).basic.as_ref().unwrap()), vec!["alice"]);
        assert!(limit(2).basic.is_none());
        assert_eq!(
            locations[2].access.basic.as_ref().unwrap().realm,
            "outer realm"
        );
        assert_eq!(limit(3).basic.as_ref().unwrap().realm, "outer realm");
        assert_eq!(names(limit(3).basic.as_ref().unwrap()), vec!["bob"]);
        assert_eq!(limit(4).basic.as_ref().unwrap().realm, "own realm");
        assert_eq!(names(limit(4).basic.as_ref().unwrap()), vec!["bob"]);
        assert!(locations[4].access.basic.is_none());
        assert!(limit(5).rules[0].allow, "свои allow/deny заменяют внешние");
        assert!(!locations[5].access.rules[0].allow);

        let missing =
            config_with_location("location /a { limit_except GET { auth_basic \"no file\"; } }")
                .unwrap_err();
        assert!(
            missing
                .to_string()
                .contains("auth_basic без auth_basic_user_file"),
            "{missing}"
        );
    }

    #[test]
    fn internal_is_location_only_non_inherited_and_unique() {
        let config =
            config_with_location("location /private { internal; } location /public { }").unwrap();
        assert!(config.sites[0].locations[0].access.internal);
        assert!(!config.sites[0].locations[1].access.internal);

        let http = text_config(
            "events {} http { internal; server { listen 127.0.0.1:9; root t; location / {} } }",
        )
        .unwrap_err();
        assert!(http.to_string().contains("не в этом блоке"), "{http}");
        let server = text_config(
            "events {} http { server { listen 127.0.0.1:9; root t; internal; location / {} } }",
        )
        .unwrap_err();
        assert!(server.to_string().contains("не в этом блоке"), "{server}");
        let args = config_with_location("location /a { internal on; }").unwrap_err();
        assert!(
            args.to_string().contains("не принимает аргументов"),
            "{args}"
        );
        let duplicate = config_with_location("location /a { internal; internal; }").unwrap_err();
        assert!(duplicate.to_string().contains("повторяется"), "{duplicate}");
    }

    #[test]
    fn fastcgi_keep_conn_inherits_overrides_and_is_validated() {
        let default = config_with_location("location /a { fastcgi_pass 127.0.0.1:9; }").unwrap();
        assert!(!default.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_keep_conn());

        // http on -> server inherits -> location inherits; location off
        // overrides only its own location; server off overrides http.
        let config = text_config(
            "events {} http { fastcgi_keep_conn on; server { listen 127.0.0.1:9; root t; location /on { fastcgi_pass 127.0.0.1:9; } location /off { fastcgi_keep_conn off; fastcgi_pass 127.0.0.1:9; } } server { listen 127.0.0.1:9; root t; fastcgi_keep_conn off; location /srv { fastcgi_pass 127.0.0.1:9; } location /back { fastcgi_keep_conn on; fastcgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        let first = &config.sites[0].locations;
        assert!(first[0].app.as_ref().unwrap().test_keep_conn());
        assert!(!first[1].app.as_ref().unwrap().test_keep_conn());
        let second = &config.sites[1].locations;
        assert!(!second[0].app.as_ref().unwrap().test_keep_conn());
        assert!(second[1].app.as_ref().unwrap().test_keep_conn());

        // Value syntax, arity and per-block duplicate.
        for location in [
            "fastcgi_pass 127.0.0.1:9; fastcgi_keep_conn;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_keep_conn on off;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_keep_conn maybe;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_keep_conn on; fastcgi_keep_conn off;",
        ] {
            let error = config_with_location(&format!("location /a {{ {location} }}")).unwrap_err();
            assert!(!error.to_string().is_empty(), "{location}");
        }

        // Explicit values at different levels are inheritance, not duplicate.
        let nested = text_config(
            "events {} http { fastcgi_keep_conn on; server { listen 127.0.0.1:9; root t; fastcgi_keep_conn on; location /a { fastcgi_keep_conn on; fastcgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        assert!(nested.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_keep_conn());

        // Not valid inside upstream; only the fastcgi family owns the flag.
        assert!(text_config(
            "events {} http { upstream u { server 127.0.0.1:9; fastcgi_keep_conn on; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .is_err());
        assert!(
            config_with_location("location /a { scgi_keep_conn on; scgi_pass 127.0.0.1:9; }")
                .is_err()
        );
        assert!(config_with_location(
            "location /a { uwsgi_keep_conn on; uwsgi_pass 127.0.0.1:9; }"
        )
        .is_err());
    }

    #[test]
    fn fastcgi_buffering_defaults_inherits_overrides_and_is_validated() {
        // nginx default: fastcgi_buffering on.
        let default = config_with_location("location /a { fastcgi_pass 127.0.0.1:9; }").unwrap();
        assert!(default.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());

        // http off -> server inherits; location can replace with on. The
        // second server switches back to on: both server/location directives
        // replace the inherited value and are not duplicates of it.
        let config = text_config(
            "events {} http { fastcgi_buffering off; server { listen 127.0.0.1:9; root t; location /off { fastcgi_pass 127.0.0.1:9; } location /on { fastcgi_buffering on; fastcgi_pass 127.0.0.1:9; } } server { listen 127.0.0.1:9; root t; fastcgi_buffering on; location /srv { fastcgi_pass 127.0.0.1:9; } location /back { fastcgi_buffering off; fastcgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        let first = &config.sites[0].locations;
        assert!(!first[0].app.as_ref().unwrap().test_buffering());
        assert!(first[1].app.as_ref().unwrap().test_buffering());
        let second = &config.sites[1].locations;
        assert!(second[0].app.as_ref().unwrap().test_buffering());
        assert!(!second[1].app.as_ref().unwrap().test_buffering());

        // A server-level directive alone reaches its locations.
        let server_only = text_config(
            "events {} http { server { listen 127.0.0.1:9; root t; fastcgi_buffering off; location /a { fastcgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        assert!(!server_only.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());

        // Value syntax, arity and duplicate in one context level.
        for location in [
            "fastcgi_pass 127.0.0.1:9; fastcgi_buffering;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_buffering on off;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_buffering maybe;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_buffering ON;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_buffering off; fastcgi_buffering off;",
            "fastcgi_pass 127.0.0.1:9; fastcgi_buffering on; fastcgi_buffering off;",
        ] {
            let error = config_with_location(&format!("location /a {{ {location} }}")).unwrap_err();
            assert!(!error.to_string().is_empty(), "{location}");
        }

        // Valid in http/server/location, not inside upstream. scgi_buffering
        // and uwsgi_buffering are the same flag on their own ProtoDraft.
        // memcached_buffering uses the same ProtoDraft.buffering flag.
        assert!(text_config(
            "events {} http { upstream u { server 127.0.0.1:9; fastcgi_buffering off; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .is_err());
        let scgi_off =
            config_with_location("location /a { scgi_pass 127.0.0.1:9; scgi_buffering off; }")
                .unwrap();
        assert!(!scgi_off.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());
        let uwsgi_off =
            config_with_location("location /a { uwsgi_pass 127.0.0.1:9; uwsgi_buffering off; }")
                .unwrap();
        assert!(!uwsgi_off.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());
        let memcached_off = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; memcached_buffering off; }",
        )
        .unwrap();
        assert!(!memcached_off.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());

        // http scgi_buffering off reaches the location; a location directive
        // replaces it. fastcgi_buffering does not touch the scgi draft.
        let scgi_inherit = text_config(
            "events {} http { scgi_buffering off; server { listen 127.0.0.1:9; root t; location /off { scgi_pass 127.0.0.1:9; } location /on { scgi_buffering on; scgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        assert!(!scgi_inherit.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());
        assert!(scgi_inherit.sites[0].locations[1]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());
        let fastcgi_does_not_affect_scgi = text_config(
            "events {} http { fastcgi_buffering off; server { listen 127.0.0.1:9; root t; location /a { scgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        assert!(fastcgi_does_not_affect_scgi.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());
        assert!(config_with_location(
            "location /a { scgi_pass 127.0.0.1:9; scgi_buffering off; scgi_buffering off; }"
        )
        .is_err());
    }

    #[test]
    fn upstream_keepalive_timeout_defaults_and_is_validated() {
        let config = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive 4; keepalive_timeout 250ms; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } location /b { fastcgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        assert_eq!(
            config.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_settings(),
            Some((4, Duration::from_millis(250)))
        );
        assert!(config.sites[0].locations[1]
            .app
            .as_ref()
            .unwrap()
            .test_pool_settings()
            .is_none());

        let default = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive 2; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .unwrap();
        assert_eq!(
            default.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_settings(),
            Some((2, Duration::from_secs(60)))
        );

        // 0 disables the idle timeout (nginx msec slot accepts zero).
        let zero = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive 2; keepalive_timeout 0; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .unwrap();
        assert_eq!(
            zero.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_settings(),
            Some((2, Duration::ZERO))
        );

        // Accepted without a keepalive directive (pool simply stays off).
        let no_keepalive = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive_timeout 5s; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .unwrap();
        assert_eq!(
            no_keepalive.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_settings(),
            Some((0, Duration::from_secs(5)))
        );

        for upstream in [
            "upstream u { server 127.0.0.1:9; keepalive_timeout 1s; keepalive_timeout 2s; }",
            "upstream u { server 127.0.0.1:9; keepalive_timeout; }",
            "upstream u { server 127.0.0.1:9; keepalive_timeout 2s 3s; }",
            "upstream u { server 127.0.0.1:9; keepalive_timeout nope; }",
            "upstream u { server 127.0.0.1:9; keepalive_timeout -1s; }",
        ] {
            let error = text_config(&format!(
                "events {{}} http {{ {upstream} server {{ listen 127.0.0.1:9; root t; location /a {{ fastcgi_pass u; }} }} }}"
            ))
            .unwrap_err();
            assert!(!error.to_string().is_empty(), "{upstream}");
        }
    }

    #[test]
    fn upstream_keepalive_time_and_requests_defaults_and_are_validated() {
        let config = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive 4; keepalive_time 250ms; keepalive_timeout 5s; keepalive_requests 3; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .unwrap();
        assert_eq!(
            config.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_policy(),
            Some((4, Duration::from_secs(5), Duration::from_millis(250), 3))
        );

        let default = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive 4; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .unwrap();
        assert_eq!(
            default.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_policy(),
            Some((
                4,
                Duration::from_secs(60),
                Duration::from_secs(60 * 60),
                1000
            ))
        );

        // 0 keepalive_time — msec-слот nginx принимает; соединение не
        // переиспользуется после первого запроса.
        let zero = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; keepalive 2; keepalive_time 0; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .unwrap();
        assert_eq!(
            zero.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_pool_policy()
                .map(|policy| policy.2),
            Some(Duration::ZERO)
        );

        for upstream in [
            "upstream u { server 127.0.0.1:9; keepalive_time 1s; keepalive_time 2s; }",
            "upstream u { server 127.0.0.1:9; keepalive_time; }",
            "upstream u { server 127.0.0.1:9; keepalive_time 1s 2s; }",
            "upstream u { server 127.0.0.1:9; keepalive_time nope; }",
            "upstream u { server 127.0.0.1:9; keepalive_time -1s; }",
            "upstream u { server 127.0.0.1:9; keepalive_requests 10; keepalive_requests 20; }",
            "upstream u { server 127.0.0.1:9; keepalive_requests; }",
            "upstream u { server 127.0.0.1:9; keepalive_requests 1 2; }",
            "upstream u { server 127.0.0.1:9; keepalive_requests nope; }",
            "upstream u { server 127.0.0.1:9; keepalive_requests -1; }",
            "upstream u { server 127.0.0.1:9; keepalive_requests 0; }",
        ] {
            let error = text_config(&format!(
                "events {{}} http {{ {upstream} server {{ listen 127.0.0.1:9; root t; location /a {{ fastcgi_pass u; }} }} }}"
            ))
            .unwrap_err();
            assert!(!error.to_string().is_empty(), "{upstream}");
        }

        // keepalive_time — директива только upstream-блока.
        for text in [
            "events {} http { keepalive_time 1s; server { listen 127.0.0.1:9; root t; } }",
            "events {} http { server { listen 127.0.0.1:9; root t; keepalive_time 1s; } }",
        ] {
            assert!(text_config(text).is_err(), "{text}");
        }
    }

    #[test]
    fn auth_request_set_http_server_location_inheritance_and_override() {
        let config = text_config(
            r#"
            events {}
            http {
                auth_request_set $from_http_a $upstream_status;
                auth_request_set $from_http_b "$from_http_a:$upstream_http_x_h";
                server {
                    listen 127.0.0.1:9;
                    root t;
                    auth_request_set $from_srv_a $upstream_http_x_s;
                    location /inherit {}
                    location /own {
                        auth_request_set $loc_a $upstream_http_x_l;
                        auth_request_set $loc_b "$loc_a:$upstream_status";
                        auth_request_set $loc_c $upstream_http_x_c;
                    }
                }
            }
            "#,
        )
        .unwrap();
        fn names(access: &crate::access::Access) -> Vec<String> {
            access
                .auth_request_sets
                .iter()
                .map(|set| set.name.clone())
                .collect()
        }
        // Собственный список server заменяет http целиком.
        assert_eq!(names(&config.sites[0].access), ["from_srv_a".to_string()]);
        assert_eq!(
            names(&config.sites[0].locations[0].access),
            ["from_srv_a".to_string()]
        );
        // Список location заменяет унаследованный server и сохраняет порядок.
        assert_eq!(
            names(&config.sites[0].locations[1].access),
            [
                "loc_a".to_string(),
                "loc_b".to_string(),
                "loc_c".to_string()
            ]
        );
        // Без директив на уровне server действует http, а location без своих
        // директив наследует уже действующий список.
        let inherited = text_config(
            r#"
            events {}
            http {
                auth_request_set $from_http_a $upstream_status;
                auth_request_set $from_http_b "$from_http_a:$upstream_http_x_h";
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location /http {}
                    location /mixed {
                        auth_request_set $mix $upstream_http_x_m;
                    }
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(
            names(&inherited.sites[0].access),
            ["from_http_a".to_string(), "from_http_b".to_string()]
        );
        assert_eq!(
            names(&inherited.sites[0].locations[0].access),
            ["from_http_a".to_string(), "from_http_b".to_string()]
        );
        assert_eq!(
            names(&inherited.sites[0].locations[1].access),
            ["mix".to_string()]
        );
    }

    #[test]
    fn auth_request_set_rejects_bad_names_unknown_vars_and_collisions() {
        let load = |location: &str| {
            text_config(&format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {location} }} }} }}"
            ))
        };
        for bad in [
            "auth_request_set $a;",
            "auth_request_set $a b c;",
            "auth_request_set a b;",
            "auth_request_set $ b;",
            "auth_request_set $1a b;",
            "auth_request_set $host x;",
            "auth_request_set $arg_q x;",
            "auth_request_set $http_x_collision x;",
            "auth_request_set $cookie_sid x;",
            "auth_request_set $sent_http_x x;",
            "auth_request_set $upstream_status x;",
            "auth_request_set $upstream_http_x x;",
            "auth_request_set $a $missing;",
            // Вне значения auth_request_set переменные upstream не известны.
            "auth_request_set $a $upstream_addr;",
        ] {
            assert!(load(bad).is_err(), "{bad}");
        }
        assert!(load("auth_request_set $a $missing;")
            .unwrap_err()
            .to_string()
            .contains("ещё не принимается"));
        assert!(load("auth_request_set $host x;")
            .unwrap_err()
            .to_string()
            .contains("повторяется"));

        // Повторное объявление/auth_request_set и пересечение с set допустимы:
        // обе директивы в nginx используют изменяемую переменную.
        let repeated =
            load("auth_request_set $a $upstream_status; auth_request_set $a \"$a:x\";").unwrap();
        assert_eq!(
            repeated.sites[0].locations[0]
                .access
                .auth_request_sets
                .len(),
            2
        );
        assert!(load("set $a from-set; auth_request_set $a $upstream_status;").is_ok());
        assert!(load("auth_request_set $a $upstream_status; set $a from-set;").is_ok());
        assert!(load("set $before $a; auth_request_set $a $upstream_status;").is_ok());

        // Переменная известна парсеру и до текстуальной директивы, поэтому
        // add_header/log_format могут на неё ссылаться.
        assert!(load("add_header X-A $a always; auth_request_set $a $upstream_http_x_a;").is_ok());
        let logged = text_config(
            "events {} http { log_format mine '$a'; server { listen 127.0.0.1:9; root t; location / { auth_request_set $a $upstream_http_x_a; } } }",
        )
        .unwrap();
        assert_eq!(logged.sites[0].locations[0].reply.headers.len(), 0);

        // В остальных шаблонах upstream-переменные по-прежнему неизвестны.
        assert!(load("add_header X-A $upstream_status always;").is_err());
        assert!(load("set $a $upstream_http_x_a;").is_err());
        assert!(text_config(
            "events {} http { log_format x '$upstream_status'; server { listen 127.0.0.1:9; root t; location / {} } }"
        )
        .is_err());

        // Существующая map-переменная не становится auth_request_set: map не
        // weak/changeable в принятой модели парсера.
        let collision = text_config(
            "events {} http { map $host $taken { default x; } server { listen 127.0.0.1:9; root t; location / { auth_request_set $taken y; } } }",
        )
        .unwrap_err();
        assert!(collision.to_string().contains("повторяется"), "{collision}");

        // auth_request_set не входит в limit_except.
        assert!(load("limit_except GET { auth_request_set $a b; }").is_err());
    }

    fn resolver_config(extra: &str, location: &str) -> Config {
        text_config(&format!(
            "events {{}} http {{ {extra} server {{ listen 127.0.0.1:0; {location} }} }}"
        ))
        .unwrap()
    }

    #[test]
    fn resolver_parses_addresses_options_defaults_and_contexts() {
        let config = resolver_config(
            "resolver 127.0.0.1 127.0.0.2:5353 [::1] [2001:db8::1]:5354 valid=7s ipv6=off; \
             resolver_timeout 4500ms;",
            "location / { proxy_pass http://127.0.0.1:9; }",
        );
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let resolver = proxy
            .resolver
            .as_ref()
            .expect("resolver is wired into Proxy");
        let settings = resolver.config();
        assert_eq!(
            settings.nameservers,
            vec![
                "127.0.0.1:53".parse().unwrap(),
                "127.0.0.2:5353".parse().unwrap(),
                "[::1]:53".parse().unwrap(),
                "[2001:db8::1]:5354".parse().unwrap(),
            ]
        );
        assert_eq!(settings.timeout, Duration::from_millis(4500));
        assert!(!settings.ipv6);
        assert!(settings.ipv4);
        assert_eq!(settings.valid, Some(Duration::from_secs(7)));

        // Defaults: port 53, both families, DNS TTL, 30s timeout.
        let config = resolver_config(
            "resolver 127.0.0.1;",
            "location / { proxy_pass http://127.0.0.1:9; }",
        );
        let settings = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .resolver
            .as_ref()
            .unwrap()
            .config()
            .clone();
        assert_eq!(settings.nameservers, vec!["127.0.0.1:53".parse().unwrap()]);
        assert_eq!(settings.timeout, Duration::from_secs(30));
        assert!(settings.ipv6 && settings.ipv4);
        assert_eq!(settings.valid, None);

        // ipv4=off is wired all the way to the core flag.
        let config = resolver_config(
            "resolver 127.0.0.1 ipv4=off valid=0;",
            "location / { proxy_pass http://127.0.0.1:9; }",
        );
        let settings = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .resolver
            .as_ref()
            .unwrap()
            .config()
            .clone();
        assert!(!settings.ipv4 && settings.ipv6);
        assert_eq!(settings.valid, Some(Duration::ZERO));
    }

    #[test]
    fn resolver_inherits_per_level_and_location_override_rebuilds_it() {
        let config = text_config(
            "events {} http { \
             resolver 127.0.0.1:5301 valid=11s; resolver_timeout 4s; \
             server { listen 127.0.0.1:0; \
               location /a { proxy_pass http://127.0.0.1:9; } \
               location /b { proxy_pass http://127.0.0.1:9; } \
               location /own { resolver 127.0.0.1:5302 ipv6=off; proxy_pass http://127.0.0.1:9; } \
               location /timeout { resolver_timeout 2s; proxy_pass http://127.0.0.1:9; } \
             } \
             server { listen 127.0.0.1:0; resolver 127.0.0.1:5303; \
               location /server-own { proxy_pass http://127.0.0.1:9; } \
             } \
             }",
        )
        .unwrap();
        let a = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let b = config.sites[0].locations[1].proxy.as_ref().unwrap();
        let own = config.sites[0].locations[2].proxy.as_ref().unwrap();
        let timeout = config.sites[0].locations[3].proxy.as_ref().unwrap();
        let http_resolver = a.resolver.as_ref().unwrap();
        assert!(Arc::ptr_eq(http_resolver, b.resolver.as_ref().unwrap()));
        assert_eq!(http_resolver.config().valid, Some(Duration::from_secs(11)));
        assert_eq!(http_resolver.config().timeout, Duration::from_secs(4));
        assert!(http_resolver.config().ipv6 && http_resolver.config().ipv4);

        let own_resolver = own.resolver.as_ref().unwrap();
        assert!(!Arc::ptr_eq(http_resolver, own_resolver));
        assert_eq!(
            own_resolver.config().nameservers,
            vec!["127.0.0.1:5302".parse().unwrap()]
        );
        assert!(!own_resolver.config().ipv6);
        // `resolver` overrides the whole directive (its `valid=`/family
        // options reset), while `resolver_timeout` is inherited separately.
        assert_eq!(own_resolver.config().valid, None);
        assert_eq!(own_resolver.config().timeout, Duration::from_secs(4));

        let timeout_resolver = timeout.resolver.as_ref().unwrap();
        assert!(!Arc::ptr_eq(http_resolver, timeout_resolver));
        assert_eq!(timeout_resolver.config().timeout, Duration::from_secs(2));
        assert_eq!(
            timeout_resolver.config().nameservers,
            http_resolver.config().nameservers
        );

        let server_own = config.sites[1].locations[0].proxy.as_ref().unwrap();
        assert_eq!(
            server_own.resolver.as_ref().unwrap().config().nameservers,
            vec!["127.0.0.1:5303".parse().unwrap()]
        );
        assert_eq!(
            server_own.resolver.as_ref().unwrap().config().timeout,
            Duration::from_secs(4)
        );
    }

    #[test]
    fn resolver_off_disables_inherited_http_resolver_and_upstream_override() {
        let config = text_config(
            "events {} http { \
             resolver 127.0.0.1:5301; resolver_timeout 4s; \
             upstream u { server 127.0.0.1:9; } \
             server { listen 127.0.0.1:0; \
               location /inherit { proxy_pass http://127.0.0.1:9; } \
               location /off { resolver off; proxy_pass http://127.0.0.1:9; } \
             } \
             }",
        )
        .unwrap();
        let inherit = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let off = config.sites[0].locations[1].proxy.as_ref().unwrap();
        assert!(inherit.resolver.is_some());
        assert!(
            off.resolver.is_none(),
            "resolver off clears the inherited instance"
        );

        for text in [
            "events {} http { resolver 127.0.0.1; server { listen 127.0.0.1:0; location / { resolver off; resolver 127.0.0.2; proxy_pass http://127.0.0.1:9; } } }",
            "events {} http { resolver 127.0.0.1; upstream u { resolver off; server dynamic.invalid:8080 resolve; } server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
            "events {} http { resolver 127.0.0.1; upstream u { resolver off; resolver 127.0.0.2; server 127.0.0.1:9; } server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        ] {
            assert!(text_config(text).is_err(), "{text}");
        }
    }

    #[test]
    fn resolver_rejects_unknown_options_and_bad_values() {
        let bad = [
            "resolver;",
            "resolver valid=30s;",
            "resolver 300.1.1.1;",
            "resolver 127.0.0.1:0;",
            "resolver 127.0.0.1:70000;",
            "resolver 127.0.0.1 valid=nope;",
            "resolver 127.0.0.1 valid=30s valid=20s;",
            "resolver 127.0.0.1 ipv6=maybe;",
            "resolver 127.0.0.1 ipv6=on ipv6=off;",
            "resolver 127.0.0.1 ipv4=maybe;",
            "resolver 127.0.0.1 foo=bar;",
            "resolver 127.0.0.1 status_zone=resolver_zone;",
            "resolver 127.0.0.1 ipv4=off ipv6=off;",
            "resolver 127.0.0.1; resolver 127.0.0.2;",
            "resolver_timeout 0;",
            "resolver_timeout 0ms;",
            "resolver_timeout bogus;",
            "resolver_timeout;",
            "resolver_timeout 1s 2s;",
            "resolver_timeout 1s; resolver_timeout 2s;",
        ];
        for directive in bad {
            let text = format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:0; location / {{ {directive} proxy_pass http://127.0.0.1:9; }} }} }}"
            );
            assert!(
                text_config(&text).is_err(),
                "directive should be rejected: {directive}"
            );
        }
        // Since nginx 1.27.3 resolver/resolver_timeout also exist in an http
        // upstream block. They remain invalid in a stream upstream.
        text_config(
            "events {} http { upstream u { resolver 127.0.0.1; resolver_timeout 2s; server 127.0.0.1:9; } server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .expect("upstream resolver is accepted in an http upstream");
        assert!(text_config(
            "events {} stream { upstream u { resolver 127.0.0.1; server 127.0.0.1:9; } server { listen 127.0.0.1:0; proxy_pass u; } }"
        )
        .is_err());
    }

    #[test]
    fn upstream_resolver_and_server_resolve_parse_to_dynamic_slots() {
        let config = text_config(
            "events {} http { \
             resolver 127.0.0.1:5300 valid=11s; resolver_timeout 4s; \
             upstream u { \
               resolver 127.0.0.1:5353 valid=5s ipv6=off; \
               resolver_timeout 2s; \
               server dynamic.invalid:8080 resolve weight=3 max_fails=2 fail_timeout=250ms backup route=r1; \
               server localhost.:9; \
             } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } \
             }",
        )
        .unwrap();
        let group = match &config.sites[0].locations[0].proxy.as_ref().unwrap().target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        assert!(group.has_dynamic());
        let peer = group
            .peers
            .iter()
            .find(|peer| peer.dynamic.is_some())
            .expect("resolve slot is a peer");
        assert_eq!(peer.weight, 3);
        assert_eq!(peer.max_fails, 2);
        assert_eq!(peer.fail_timeout, Duration::from_millis(250));
        assert!(peer.backup);
        assert_eq!(peer.route.as_deref(), Some("r1"));
        let dynamic = peer.dynamic.as_ref().expect("resolve slot is dynamic");
        assert_eq!(dynamic.host, "dynamic.invalid");
        assert_eq!(dynamic.port, 8080);
        let settings = dynamic.resolver.config();
        assert_eq!(
            settings.nameservers,
            vec!["127.0.0.1:5353".parse().unwrap()]
        );
        assert_eq!(settings.timeout, Duration::from_secs(2));
        assert_eq!(settings.valid, Some(Duration::from_secs(5)));
        assert!(!settings.ipv6 && settings.ipv4);
        assert!(
            dynamic.state.lock().unwrap().addrs.is_empty(),
            "dynamic host is not OS-resolved at load"
        );
        assert!(
            !group
                .live_addrs()
                .contains(&"0.0.0.0:8080".parse().unwrap()),
            "the placeholder address is never a live backend"
        );

        // Without an upstream `resolver`, an http-level resolver is inherited,
        // and the upstream timeout (when set) overrides its timeout for this
        // upstream only.
        let config = text_config(
            "events {} http { resolver 127.0.0.1:5300 valid=11s; resolver_timeout 4s; \
             upstream u { resolver_timeout 2s; server dynamic.invalid:8080 resolve; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let group = match &config.sites[0].locations[0].proxy.as_ref().unwrap().target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        let dynamic = group.peers[0].dynamic.as_ref().unwrap();
        let settings = dynamic.resolver.config();
        assert_eq!(
            settings.nameservers,
            vec!["127.0.0.1:5300".parse().unwrap()]
        );
        assert_eq!(settings.valid, Some(Duration::from_secs(11)));
        assert_eq!(settings.timeout, Duration::from_secs(2));

        // No inherited timeout override: the http-level resolver instance and
        // its timeout (4s) are shared.
        let config = text_config(
            "events {} http { resolver 127.0.0.1:5300; resolver_timeout 4s; \
             upstream u { server dynamic.invalid:8080 resolve; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let http_proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let group = match &http_proxy.target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        assert!(Arc::ptr_eq(
            &group.peers[0].dynamic.as_ref().unwrap().resolver,
            http_proxy.resolver.as_ref().unwrap()
        ));
        assert_eq!(
            group.peers[0]
                .dynamic
                .as_ref()
                .unwrap()
                .resolver
                .config()
                .timeout,
            Duration::from_secs(4)
        );
    }

    #[test]
    fn upstream_server_resolve_requires_resolver_and_is_http_only() {
        let bad = [
            "upstream u { server dynamic.invalid:8080 resolve; }",
            "upstream u { server dynamic.invalid:8080 resolve; server 127.0.0.1:9; }",
            "upstream u { resolver 127.0.0.1; resolver 127.0.0.2; server 127.0.0.1:9; }",
            "upstream u { resolver_timeout 1s; resolver_timeout 2s; resolver 127.0.0.1; server 127.0.0.1:9; }",
            "upstream u { resolver 127.0.0.1 valid=nope; server 127.0.0.1:9; }",
            "upstream u { resolver 127.0.0.1 ipv4=off ipv6=off; server 127.0.0.1:9; }",
            "upstream u { resolver; server 127.0.0.1:9; }",
            "upstream u { resolver 127.0.0.1; resolver_timeout 0; server 127.0.0.1:9; }",
            "upstream u { server 127.0.0.1:9 unknown; }",
            "upstream u { server 127.0.0.1:9 service=http resolve; }",
        ];
        for extra in bad {
            let text = format!(
                "events {{}} http {{ {extra} server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://u; }} }} }}"
            );
            assert!(text_config(&text).is_err(), "should be rejected: {extra}");
        }
        // `resolve` on a numeric address is accepted but stays a static peer.
        let config = text_config(
            "events {} http { upstream u { server 127.0.0.1:9 resolve; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let group = match &config.sites[0].locations[0].proxy.as_ref().unwrap().target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        assert!(!group.has_dynamic());
        assert_eq!(
            group.live_addrs(),
            vec!["127.0.0.1:9".parse::<SocketAddr>().unwrap()]
        );
    }

    #[test]
    fn upstream_zone_accepts_size_and_shared_name() {
        text_config(
            "events {} http { \
             upstream a { zone shared 64k; server 127.0.0.1:9; } \
             upstream b { zone shared; server 127.0.0.1:9; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://a; } } }",
        )
        .expect("shared upstream zone");

        text_config(
            "events {} stream { upstream u { zone stream_peers 32k; server 127.0.0.1:9; } \
             server { listen 127.0.0.1:0; proxy_pass u; } }",
        )
        .expect("stream upstream zone");
    }

    #[test]
    fn upstream_zone_rejects_missing_size_conflict_and_repeat() {
        let bad = [
            "upstream u { zone backend; server 127.0.0.1:9; }",
            "upstream u { zone backend 0; server 127.0.0.1:9; }",
            "upstream u { zone backend 64k 32k; server 127.0.0.1:9; }",
            "upstream u { zone; server 127.0.0.1:9; }",
            "upstream u { zone backend 64k; zone other 64k; server 127.0.0.1:9; }",
            "upstream a { zone shared 64k; server 127.0.0.1:9; } \
             upstream b { zone shared 32k; server 127.0.0.1:9; }",
        ];
        for extra in bad {
            let text = format!(
                "events {{}} http {{ {extra} server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://u; }} }} }}"
            );
            let err = text_config(&text).unwrap_err();
            assert!(err.to_string().contains("zone"), "{extra} -> {err}");
        }
        let outside = text_config(
            "events {} http { zone backend 64k; server { listen 127.0.0.1:0; location / { root t; } } }",
        )
        .unwrap_err();
        assert!(outside.to_string().contains("не в этом блоке"), "{outside}");
    }

    #[test]
    fn upstream_server_service_requires_resolve_hostname_and_resolver() {
        let config = text_config(
            "events {} http { resolver 127.0.0.1:5353 ipv6=off; \
             upstream u { server backend.example service=http resolve; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let group = match &config.sites[0].locations[0].proxy.as_ref().unwrap().target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        assert!(group.has_dynamic());
        let dynamic = group.peers[0]
            .dynamic
            .as_ref()
            .expect("SRV slot is dynamic");
        assert_eq!(dynamic.host, "backend.example");
        assert_eq!(dynamic.service.as_deref(), Some("http"));
        assert!(dynamic.state.lock().unwrap().addrs.is_empty());

        let dotted = text_config(
            "events {} http { \
             upstream u { resolver 127.0.0.1:5353; \
               server backend.example service=_http._tcp resolve weight=3 backup; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let group = match &dotted.sites[0].locations[0].proxy.as_ref().unwrap().target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        let peer = &group.peers[0];
        assert_eq!(peer.weight, 3);
        assert!(peer.backup);
        assert_eq!(
            peer.dynamic.as_ref().unwrap().service.as_deref(),
            Some("_http._tcp")
        );

        let bad = [
            "upstream u { resolver 127.0.0.1; server backend.example service=http; }",
            "upstream u { resolver 127.0.0.1; server backend.example service= resolve; }",
            "upstream u { resolver 127.0.0.1; server backend.example:80 service=http resolve; }",
            "upstream u { resolver 127.0.0.1; server 127.0.0.1 service=http resolve; }",
            "upstream u { resolver 127.0.0.1; server unix:/tmp/nginr-srv.sock service=http resolve; }",
            "upstream u { server backend.example service=http resolve; }",
        ];
        for extra in bad {
            let text = format!(
                "events {{}} http {{ {extra} server {{ listen 127.0.0.1:0; location / {{ proxy_pass http://u; }} }} }}"
            );
            assert!(text_config(&text).is_err(), "should be rejected: {extra}");
        }
        assert!(text_config(
            "events {} stream { upstream u { server backend.example service=http resolve; } server { listen 127.0.0.1:0; proxy_pass u; } }"
        )
        .is_err());
        assert!(text_config(
            "events {} stream { upstream u { resolver 127.0.0.1; server backend.example service=http resolve; } server { listen 127.0.0.1:0; proxy_pass u; } }"
        )
        .is_err());
    }

    #[test]
    fn proxy_pass_hostname_uses_resolver_instead_of_os_at_config_load() {
        // With an effective resolver, a literal hostname must not be
        // OS-resolved while loading the config.
        let config = resolver_config(
            "resolver 127.0.0.1:5353 ipv6=off;",
            "location / { proxy_pass http://this-name-does-not-resolve.invalid:8080; }",
        );
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        match &proxy.target {
            Target::Host(host) => {
                assert!(host.startup_addrs().is_empty());
            }
            other => panic!("expected hostname target, got {other:?}"),
        }
        // The same config without a resolver fails at load: the startup OS
        // resolution replaces the old "нет upstream" error.
        let text = "events {} http { server { listen 127.0.0.1:0; location / { proxy_pass http://this-name-does-not-resolve.invalid:8080; } } }";
        assert!(text_config(text).is_err());

        // Inherited resolvers also make the hostname lazy.
        let config = resolver_config(
            "resolver 127.0.0.1:5353;",
            "location / { resolver_timeout 1s; proxy_pass http://still-not-resolved.invalid; }",
        );
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        match &proxy.target {
            Target::Host(host) => assert!(host.startup_addrs().is_empty()),
            other => panic!("expected hostname target, got {other:?}"),
        }
    }

    #[test]
    fn startup_hostname_resolution_keeps_localhost_and_ip_literals_unchanged() {
        let config = text_config(
            "events {} http { server { listen 127.0.0.1:0; \
             location /ip { proxy_pass http://127.0.0.1:9; } \
             location /lh { proxy_pass http://localhost:9; } \
             location /name { proxy_pass http://localhost.:9; } \
             } }",
        )
        .unwrap();
        let ip = config.sites[0].locations[0].proxy.as_ref().unwrap();
        assert!(matches!(ip.target, Target::Addr(addr) if addr == "127.0.0.1:9".parse().unwrap()));
        let lh = config.sites[0].locations[1].proxy.as_ref().unwrap();
        assert!(
            matches!(&lh.target, Target::Addr(addr) if *addr == "127.0.0.1:9".parse().unwrap())
        );
        let name = config.sites[0].locations[2].proxy.as_ref().unwrap();
        match &name.target {
            Target::Host(host) => {
                assert!(!host.startup_addrs().is_empty());
                assert!(host
                    .startup_addrs()
                    .contains(&"127.0.0.1:9".parse().unwrap()));
            }
            other => panic!("expected hostname target, got {other:?}"),
        }
        // Startup OS resolution collects every address returned by the
        // operating system, IPv4 first and deduplicated.
        let expected = os_resolve_host("localhost.", 9).unwrap();
        assert!(expected.contains(&"127.0.0.1:9".parse().unwrap()));
        let host = match &name.target {
            Target::Host(host) => host,
            _ => unreachable!(),
        };
        assert_eq!(host.startup_addrs(), expected.as_slice());
    }

    #[test]
    fn upstream_hostname_expands_to_all_startup_addresses() {
        let config = text_config(
            "events {} http { upstream u { server localhost.:8080; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let group = match &proxy.target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        let expected = os_resolve_host("localhost.", 8080).unwrap();
        assert!(expected.contains(&"127.0.0.1:8080".parse().unwrap()));
        assert_eq!(group.live_addrs(), expected);

        // IP literals and bare localhost remain one peer.
        let config = text_config(
            "events {} http { upstream u { server 127.0.0.1:9; server localhost:10; } \
             server { listen 127.0.0.1:0; location / { proxy_pass http://u; } } }",
        )
        .unwrap();
        let group = match &config.sites[0].locations[0].proxy.as_ref().unwrap().target {
            Target::Group(group) => group,
            other => panic!("expected upstream group, got {other:?}"),
        };
        assert_eq!(
            group.live_addrs(),
            vec![
                "127.0.0.1:9".parse::<SocketAddr>().unwrap(),
                "127.0.0.1:10".parse().unwrap(),
            ]
        );
    }

    #[test]
    fn startup_os_lookup_falls_back_only_for_a_single_trailing_dot() {
        let v4: SocketAddr = "127.0.0.1:8080".parse().unwrap();
        let v6: SocketAddr = "[::1]:8080".parse().unwrap();

        // A rejected absolute FQDN is retried once without the root dot; the
        // address list (including all IPv4/IPv6 results) is returned intact.
        let mut calls = Vec::new();
        let resolved = os_resolve_host_with("localhost.", |name| {
            calls.push(name.to_string());
            if name == "localhost." {
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "dotted name rejected",
                ))
            } else {
                Ok(vec![v4, v6])
            }
        })
        .unwrap();
        assert_eq!(calls, vec!["localhost.", "localhost"]);
        assert_eq!(resolved, vec![v4, v6]);

        // A successful verbatim lookup is never retried.
        let mut calls = Vec::new();
        let resolved = os_resolve_host_with("localhost.", |name| {
            calls.push(name.to_string());
            Ok(vec![v6])
        })
        .unwrap();
        assert_eq!(calls, vec!["localhost."]);
        assert_eq!(resolved, vec![v6]);

        // An empty answer is treated like a failed lookup for the fallback.
        let mut calls = Vec::new();
        let resolved = os_resolve_host_with("localhost.", |name| {
            calls.push(name.to_string());
            Ok(if name == "localhost." {
                Vec::new()
            } else {
                vec![v4]
            })
        })
        .unwrap();
        assert_eq!(calls, vec!["localhost.", "localhost"]);
        assert_eq!(resolved, vec![v4]);

        // At most one dot is removed; double dots and the root stay untouched.
        for host in ["localhost..", ".", ""] {
            let mut calls = Vec::new();
            let result = os_resolve_host_with(host, |name| {
                calls.push(name.to_string());
                Err(std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "rejected",
                ))
            });
            assert!(result.is_err());
            assert_eq!(calls, vec![host], "must not strip a non-FQDN host");
        }

        // If the fallback fails too, keep the error from the original lookup.
        let mut calls = Vec::new();
        let err = os_resolve_host_with("missing.invalid.", |name| {
            calls.push(name.to_string());
            Err(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("cannot resolve {name}"),
            ))
        })
        .unwrap_err();
        assert_eq!(calls, vec!["missing.invalid.", "missing.invalid"]);
        assert_eq!(err.to_string(), "cannot resolve missing.invalid.");
    }

    fn if_config(if_text: &str) -> String {
        format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {if_text} }} }} }}"
        )
    }

    #[test]
    fn route01_if_conditions_parse_all_operators_and_file_tests() {
        let body = r#"
            if ($uri) { set $a 1; }
            if ($arg_x = "$arg_y") { return 200; }
            if ($arg_x != "lit") { rewrite ^ /x last; }
            if ($uri ~ "^/(foo)$") { set $cap $1; }
            if ($uri ~* "BAR") { break; }
            if ($uri !~ "Foo") { return 204; }
            if ($uri !~* "Foo") { return 204; }
            if (-f $request_filename) { return 200; }
            if (-d $document_root) { return 200; }
            if (-e "/tmp/a b") { return 200; }
            if (-x $request_filename) { return 200; }
            if (!-f $request_filename) { return 200; }
            if (!-d $document_root) { return 200; }
            if (!-e /nope) { return 200; }
            if (!-x /nope) { return 200; }
        "#;
        let config = text_config(&if_config(body)).unwrap();
        let script = &config.sites[0].locations[0].script;
        assert_eq!(script.len(), 15, "{script:?}");
        assert!(matches!(
            &script[0],
            Op::If {
                cond: Cond::Truthy { name },
                ..
            } if name == "uri"
        ));
        assert!(matches!(
            &script[1],
            Op::If {
                cond: Cond::Eq { name, .. },
                ..
            } if name == "arg_x"
        ));
        assert!(matches!(
            &script[2],
            Op::If {
                cond: Cond::Ne { name, .. },
                ..
            } if name == "arg_x"
        ));
        assert!(matches!(
            &script[3],
            Op::If {
                cond: Cond::Re { negate: false, .. },
                ..
            }
        ));
        assert!(matches!(
            &script[5],
            Op::If {
                cond: Cond::Re { negate: true, .. },
                ..
            }
        ));
        assert!(matches!(
            &script[7],
            Op::If {
                cond: Cond::File {
                    op: vars::FileTest::File,
                    negate: false,
                    ..
                },
                ..
            }
        ));
        assert!(matches!(
            &script[14],
            Op::If {
                cond: Cond::File {
                    op: vars::FileTest::Exec,
                    negate: true,
                    ..
                },
                ..
            }
        ));

        // `~` и `!~` компилируются без caseless, `~*`/`!~*` — с caseless.
        let cases = [
            ("if ($uri ~ \"^/Foo$\") { return 200; }", false, false),
            ("if ($uri !~ \"^/Foo$\") { return 200; }", false, true),
            ("if ($uri ~* \"^/foo$\") { return 200; }", true, false),
            ("if ($uri !~* \"^/foo$\") { return 200; }", true, true),
        ];
        for (text, ignore_case, negate) in cases {
            let config = text_config(&if_config(text)).unwrap();
            let Op::If {
                cond:
                    Cond::Re {
                        pattern,
                        negate: got_negate,
                        ..
                    },
                ..
            } = &config.sites[0].locations[0].script[0]
            else {
                panic!("not regex condition: {text}");
            };
            assert_eq!(*got_negate, negate, "{text}");
            assert_eq!(pattern.is_match("/FOO"), ignore_case, "{text}");
        }
    }

    #[test]
    fn route01_if_rejects_invalid_arity_operators_bodies_and_names() {
        let cases = [
            ("if ($uri == /x) { return 200; }", "неизвестный оператор"),
            ("if ($uri =) { return 200; }", "условие"),
            ("if ($uri = /x extra) { return 200; }", "условие"),
            (
                "if (-z /tmp) { return 200; }",
                "неизвестный файловый оператор",
            ),
            (
                "if (!-z /tmp) { return 200; }",
                "неизвестный файловый оператор",
            ),
            ("if (/tmp) { return 200; }", "слева должна быть переменная"),
            ("if (! $uri) { return 200; }", "условие"),
            ("if () { return 200; }", "пустое условие"),
            ("if $uri = /x { return 200; }", "скобках"),
            (
                "if ($no_such_var) { return 200; }",
                "есть в nginx, у нас пока нет",
            ),
            (
                "if ($uri) { add_header X-A 1; }",
                "директива add_header есть в nginx, у нас пока нет",
            ),
            (
                "if ($uri) { root /elsewhere; }",
                "директива root есть в nginx, у нас пока нет",
            ),
            (
                "if ($uri) { proxy_pass http://127.0.0.1:9; }",
                "директива proxy_pass есть в nginx, у нас пока нет",
            ),
            (
                "if ($uri) { if ($arg_a) { return 200; } }",
                "директива if есть в nginx, у нас пока нет",
            ),
        ];
        for (text, needle) in cases {
            let err = text_config(&if_config(text)).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }

        // Ошибки компиляции regex и неизменяемые встроенные имена.
        let bad_regex =
            text_config(&if_config("if ($uri ~ '(a)\\1') { return 200; }")).unwrap_err();
        assert!(
            bad_regex.to_string().contains("обратная ссылка"),
            "{bad_regex}"
        );
        let bad_regex =
            text_config(&if_config("if ($uri ~ '[unclosed') { return 200; }")).unwrap_err();
        assert!(
            bad_regex.to_string().contains("выражение не разобрано"),
            "{bad_regex}"
        );
        let bad_set = text_config(&if_config("set $uri x;")).unwrap_err();
        assert!(
            bad_set.to_string().contains("встроенная переменная"),
            "{bad_set}"
        );
        let bad_set = text_config(&if_config("set $document_root x;")).unwrap_err();
        assert!(
            bad_set.to_string().contains("встроенная переменная"),
            "{bad_set}"
        );
    }

    #[test]
    fn route02_rewrite_parse_handles_flags_query_suffix_and_rejects_bad_forms() {
        let config = text_config(&if_config(
            "rewrite ^/a$ /b? last; \
             rewrite ^/b$ /c?x=1? redirect; \
             rewrite ^/c$ /d break; \
             rewrite ^/d$ https://example.test/e permanent;",
        ))
        .unwrap();
        let script = &config.sites[0].locations[0].script;
        let flags: Vec<_> = script
            .iter()
            .map(|op| match op {
                Op::Rewrite {
                    flag,
                    drop_args,
                    auto_redirect,
                    ..
                } => (*flag, *drop_args, *auto_redirect),
                other => panic!("not rewrite: {other:?}"),
            })
            .collect();
        assert_eq!(
            flags,
            vec![
                (RewriteFlag::Last, true, false),
                (RewriteFlag::Redirect, true, false),
                (RewriteFlag::Break, false, false),
                (RewriteFlag::Permanent, false, true),
            ]
        );
        // авто-redirect по абсолютному URL и по $scheme, даже без флага
        let config = text_config(&if_config(
            "rewrite ^/abs$ http://example.test/x; \
             rewrite ^/sch$ $scheme://$host/y;",
        ))
        .unwrap();
        for op in &config.sites[0].locations[0].script {
            match op {
                Op::Rewrite {
                    flag,
                    auto_redirect,
                    ..
                } => {
                    assert_eq!(*flag, RewriteFlag::Last);
                    assert!(*auto_redirect);
                }
                other => panic!("not rewrite: {other:?}"),
            }
        }

        let cases = [
            ("rewrite ^/x$;", "выражение, замена и флаг"),
            ("rewrite ^/x$ /y bogus;", "rewrite: флаг"),
            ("rewrite ^/x$ ? last;", "пустая замена"),
            ("rewrite ^/x$ /y extra extra2;", "выражение, замена и флаг"),
            ("rewrite (a)\\1 /x break;", "обратная ссылка"),
            ("rewrite ^/x$ \"a\\r\\nb\" last;", "перевод строки"),
        ];
        for (text, needle) in cases {
            let err = text_config(&if_config(text)).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }
    }

    #[test]
    fn fastcgi_error_and_request_policy_inherits_overrides_and_validates() {
        // Defaults: intercept off, no retry limits, headers/body forwarded.
        let default = config_with_location("location /a { fastcgi_pass 127.0.0.1:9; }").unwrap();
        let app = default.sites[0].locations[0].app.as_ref().unwrap();
        assert_eq!(
            app.test_fastcgi_policy(),
            (false, Duration::ZERO, 0, true, true)
        );

        // http -> server -> location inheritance; explicit child values
        // override only that context.
        let config = text_config(
            r#"events {} http {
                fastcgi_intercept_errors on;
                fastcgi_next_upstream_timeout 1500ms;
                fastcgi_next_upstream_tries 3;
                fastcgi_pass_request_headers off;
                fastcgi_pass_request_body off;
                server {
                    listen 127.0.0.1:9; root t;
                    location /inherit { fastcgi_pass 127.0.0.1:9; }
                    location /override {
                        fastcgi_intercept_errors off;
                        fastcgi_next_upstream_timeout 2s;
                        fastcgi_next_upstream_tries 0;
                        fastcgi_pass_request_headers on;
                        fastcgi_pass_request_body on;
                        fastcgi_pass 127.0.0.1:9;
                    }
                }
                server {
                    listen 127.0.0.1:9; root t;
                    fastcgi_intercept_errors off;
                    fastcgi_next_upstream_timeout 0;
                    fastcgi_next_upstream_tries 0;
                    fastcgi_pass_request_headers on;
                    fastcgi_pass_request_body on;
                    location /server { fastcgi_pass 127.0.0.1:9; }
                    location /back {
                        fastcgi_intercept_errors on;
                        fastcgi_next_upstream_timeout 1m;
                        fastcgi_next_upstream_tries 7;
                        fastcgi_pass_request_headers off;
                        fastcgi_pass_request_body off;
                        fastcgi_pass 127.0.0.1:9;
                    }
                }
            }"#,
        )
        .unwrap();
        let first = &config.sites[0].locations;
        assert_eq!(
            first[0].app.as_ref().unwrap().test_fastcgi_policy(),
            (true, Duration::from_millis(1500), 3, false, false)
        );
        assert_eq!(
            first[1].app.as_ref().unwrap().test_fastcgi_policy(),
            (false, Duration::from_secs(2), 0, true, true)
        );
        let second = &config.sites[1].locations;
        assert_eq!(
            second[0].app.as_ref().unwrap().test_fastcgi_policy(),
            (false, Duration::ZERO, 0, true, true)
        );
        assert_eq!(
            second[1].app.as_ref().unwrap().test_fastcgi_policy(),
            (true, Duration::from_secs(60), 7, false, false)
        );

        // Value syntax, arity and per-context duplicate.
        for directive in [
            "fastcgi_intercept_errors;",
            "fastcgi_intercept_errors on off;",
            "fastcgi_intercept_errors maybe;",
            "fastcgi_intercept_errors on; fastcgi_intercept_errors off;",
            "fastcgi_pass_request_headers;",
            "fastcgi_pass_request_headers on off;",
            "fastcgi_pass_request_headers maybe;",
            "fastcgi_pass_request_headers on; fastcgi_pass_request_headers off;",
            "fastcgi_pass_request_body;",
            "fastcgi_pass_request_body on off;",
            "fastcgi_pass_request_body maybe;",
            "fastcgi_pass_request_body on; fastcgi_pass_request_body off;",
            "fastcgi_next_upstream_timeout;",
            "fastcgi_next_upstream_timeout abc;",
            "fastcgi_next_upstream_timeout -1;",
            "fastcgi_next_upstream_timeout 1x;",
            "fastcgi_next_upstream_timeout 10s 20s;",
            "fastcgi_next_upstream_timeout 1s; fastcgi_next_upstream_timeout 2s;",
            "fastcgi_next_upstream_tries;",
            "fastcgi_next_upstream_tries abc;",
            "fastcgi_next_upstream_tries -1;",
            "fastcgi_next_upstream_tries 1.5;",
            "fastcgi_next_upstream_tries 1 2;",
            "fastcgi_next_upstream_tries 1; fastcgi_next_upstream_tries 2;",
        ] {
            let result = config_with_location(&format!(
                "location /a {{ fastcgi_pass 127.0.0.1:9; {directive} }}"
            ));
            let error = result.unwrap_err().to_string();
            assert!(!error.is_empty(), "{directive}");
            if directive.contains("; fastcgi_") {
                assert!(error.contains("повторяется"), "{directive} -> {error}");
            }
        }

        // Zero has the nginx "disabled/unlimited" meaning, and millisecond
        // values are accepted by the timeout slot.
        let zero = config_with_location(
            "location /a { fastcgi_pass 127.0.0.1:9; fastcgi_next_upstream_timeout 0; fastcgi_next_upstream_tries 0; }",
        )
        .unwrap();
        assert_eq!(
            zero.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_fastcgi_policy(),
            (false, Duration::ZERO, 0, true, true)
        );

        // Same directive at different levels is inheritance, not a duplicate.
        let nested = text_config(
            "events {} http { fastcgi_intercept_errors on; fastcgi_pass_request_headers off; fastcgi_pass_request_body off; server { listen 127.0.0.1:9; root t; fastcgi_intercept_errors on; fastcgi_next_upstream_timeout 2s; location /a { fastcgi_next_upstream_timeout 2s; fastcgi_intercept_errors on; fastcgi_pass_request_headers off; fastcgi_pass_request_body off; fastcgi_pass 127.0.0.1:9; } } }",
        )
        .unwrap();
        assert_eq!(
            nested.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_fastcgi_policy(),
            (true, Duration::from_secs(2), 0, false, false)
        );

        // The FastCGI/SCGI/uWSGI request controls are module-scoped in nginx:
        // another app module's directive is parsed (and simply not used by the
        // active handler), not a syntax error. Memcached has no such controls
        // (nginx hardcodes intercept_errors and pass_request_* = 0) and still
        // rejects them; none of them belongs in an upstream block.
        for text in [
            "location /a { memcached_pass 127.0.0.1:9; memcached_intercept_errors on; }",
            "location /a { memcached_pass 127.0.0.1:9; memcached_pass_request_body off; }",
            "location /a { memcached_pass 127.0.0.1:9; memcached_next_upstream non_idempotent; }",
        ] {
            assert!(config_with_location(text).is_err(), "{text}");
        }
        for text in [
            "location /a { fastcgi_pass 127.0.0.1:9; scgi_intercept_errors on; }",
            "location /a { fastcgi_pass 127.0.0.1:9; uwsgi_pass_request_body off; }",
            "location /a { fastcgi_pass 127.0.0.1:9; scgi_next_upstream_tries 1; }",
        ] {
            assert!(config_with_location(text).is_ok(), "{text}");
        }
        assert!(text_config(
            "events {} http { upstream u { server 127.0.0.1:9; fastcgi_intercept_errors on; } server { listen 127.0.0.1:9; root t; location /a { fastcgi_pass u; } } }",
        )
        .is_err());
    }

    #[test]
    fn scgi_uwsgi_error_and_request_policy_inherits_overrides_and_validates() {
        for family in ["scgi", "uwsgi"] {
            let pass = format!("{family}_pass 127.0.0.1:9;");
            let default = config_with_location(&format!("location /a {{ {pass} }}")).unwrap();
            let app = default.sites[0].locations[0].app.as_ref().unwrap();
            assert_eq!(
                app.test_fastcgi_policy(),
                (false, Duration::ZERO, 0, true, true),
                "{family}: nginx defaults (intercept off, no limits, headers/body on)"
            );

            let config = text_config(&format!(
                r#"events {{}} http {{
                    {family}_intercept_errors on;
                    {family}_next_upstream_timeout 1500ms;
                    {family}_next_upstream_tries 3;
                    {family}_pass_request_headers off;
                    {family}_pass_request_body off;
                    server {{
                        listen 127.0.0.1:9; root t;
                        location /inherit {{ {pass} }}
                        location /override {{
                            {family}_intercept_errors off;
                            {family}_next_upstream_timeout 2s;
                            {family}_next_upstream_tries 0;
                            {family}_pass_request_headers on;
                            {family}_pass_request_body on;
                            {pass}
                        }}
                    }}
                    server {{
                        listen 127.0.0.1:9; root t;
                        {family}_intercept_errors off;
                        {family}_next_upstream_timeout 0;
                        {family}_next_upstream_tries 0;
                        {family}_pass_request_headers on;
                        {family}_pass_request_body on;
                        location /server {{ {pass} }}
                        location /back {{
                            {family}_intercept_errors on;
                            {family}_next_upstream_timeout 1m;
                            {family}_next_upstream_tries 7;
                            {family}_pass_request_headers off;
                            {family}_pass_request_body off;
                            {pass}
                        }}
                    }}
                }}"#
            ))
            .unwrap();
            let first = &config.sites[0].locations;
            assert_eq!(
                first[0].app.as_ref().unwrap().test_fastcgi_policy(),
                (true, Duration::from_millis(1500), 3, false, false),
                "{family} inherits http policy"
            );
            assert_eq!(
                first[1].app.as_ref().unwrap().test_fastcgi_policy(),
                (false, Duration::from_secs(2), 0, true, true),
                "{family} location overrides http policy"
            );
            let second = &config.sites[1].locations;
            assert_eq!(
                second[0].app.as_ref().unwrap().test_fastcgi_policy(),
                (false, Duration::ZERO, 0, true, true),
                "{family} server overrides http policy"
            );
            assert_eq!(
                second[1].app.as_ref().unwrap().test_fastcgi_policy(),
                (true, Duration::from_secs(60), 7, false, false),
                "{family} location overrides server policy"
            );

            // Per-context duplicate and syntax/arity validation, same rules as
            // the fastcgi_* slots (ngx_conf_set_flag_slot / msec / num).
            for directive in [
                format!("{family}_intercept_errors;"),
                format!("{family}_intercept_errors on off;"),
                format!("{family}_intercept_errors maybe;"),
                format!("{family}_intercept_errors on; {family}_intercept_errors off;"),
                format!("{family}_pass_request_headers;"),
                format!("{family}_pass_request_headers on off;"),
                format!("{family}_pass_request_headers maybe;"),
                format!("{family}_pass_request_headers on; {family}_pass_request_headers off;"),
                format!("{family}_pass_request_body;"),
                format!("{family}_pass_request_body on off;"),
                format!("{family}_pass_request_body maybe;"),
                format!("{family}_pass_request_body on; {family}_pass_request_body off;"),
                format!("{family}_next_upstream_timeout;"),
                format!("{family}_next_upstream_timeout abc;"),
                format!("{family}_next_upstream_timeout -1;"),
                format!("{family}_next_upstream_timeout 1x;"),
                format!("{family}_next_upstream_timeout 10s 20s;"),
                format!("{family}_next_upstream_timeout 1s; {family}_next_upstream_timeout 2s;"),
                format!("{family}_next_upstream_tries;"),
                format!("{family}_next_upstream_tries abc;"),
                format!("{family}_next_upstream_tries -1;"),
                format!("{family}_next_upstream_tries 1.5;"),
                format!("{family}_next_upstream_tries 1 2;"),
                format!("{family}_next_upstream_tries 1; {family}_next_upstream_tries 2;"),
            ] {
                let result = config_with_location(&format!("location /a {{ {pass} {directive} }}"));
                let error = result.unwrap_err().to_string();
                assert!(!error.is_empty(), "{directive}");
                if directive.contains(&format!("; {family}_")) {
                    assert!(error.contains("повторяется"), "{directive} -> {error}");
                }
            }

            // Zero means disabled/unlimited and milliseconds are accepted.
            let zero = config_with_location(&format!(
                "location /a {{ {pass} {family}_next_upstream_timeout 0; {family}_next_upstream_tries 0; }}"
            ))
            .unwrap();
            assert_eq!(
                zero.sites[0].locations[0]
                    .app
                    .as_ref()
                    .unwrap()
                    .test_fastcgi_policy(),
                (false, Duration::ZERO, 0, true, true)
            );

            // Same directive at http/server/location is inheritance, not a
            // duplicate. Only upstream blocks remain invalid for these slots.
            let nested = text_config(&format!(
                "events {{}} http {{ {family}_intercept_errors on; {family}_pass_request_headers off; {family}_pass_request_body off; server {{ listen 127.0.0.1:9; root t; {family}_intercept_errors on; {family}_next_upstream_timeout 2s; location /a {{ {family}_next_upstream_timeout 2s; {family}_intercept_errors on; {family}_pass_request_headers off; {family}_pass_request_body off; {pass} }} }} }}"
            ))
            .unwrap();
            assert_eq!(
                nested.sites[0].locations[0]
                    .app
                    .as_ref()
                    .unwrap()
                    .test_fastcgi_policy(),
                (true, Duration::from_secs(2), 0, false, false)
            );
            assert!(text_config(&format!(
                "events {{}} http {{ upstream u {{ server 127.0.0.1:9; {family}_intercept_errors on; }} server {{ listen 127.0.0.1:9; root t; location /a {{ {family}_pass u; }} }} }}"
            ))
            .is_err());
        }
    }

    #[test]
    fn scgi_uwsgi_next_upstream_accepts_fcgi_subset_and_rejects_the_rest() {
        for family in ["scgi", "uwsgi"] {
            let pass = format!("{family}_pass 127.0.0.1:9;");
            for flags in [
                "error",
                "timeout",
                "non_idempotent",
                "invalid_header",
                "error timeout non_idempotent invalid_header",
                "off",
            ] {
                let result = config_with_location(&format!(
                    "location /a {{ {pass} {family}_next_upstream {flags}; }}"
                ));
                assert!(result.is_ok(), "{family} {flags}: {:?}", result.err());
            }
            // error|timeout|non_idempotent|invalid_header|off is the supported
            // open-source subset; the remaining nginx bitmask values (http_*,
            // updating, denied) are still explicitly rejected.
            for flags in [
                "http_500", "http_503", "http_403", "http_404", "http_429", "updating", "denied",
            ] {
                let error = config_with_location(&format!(
                    "location /a {{ {pass} {family}_next_upstream {flags}; }}"
                ))
                .unwrap_err()
                .to_string();
                assert!(
                    error.contains("есть в nginx, у нас пока нет"),
                    "{family} {flags}: {error}"
                );
            }
        }
    }

    #[test]
    fn app_next_upstream_invalid_header_defaults_inherit_accumulate_and_off() {
        let default = config_with_location("location /a { fastcgi_pass 127.0.0.1:9; }").unwrap();
        assert_eq!(
            default.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_next_upstream(),
            (true, true, false, false)
        );
        for family in ["fastcgi", "scgi", "uwsgi"] {
            let pass = format!("{family}_pass 127.0.0.1:9;");
            let config = text_config(&format!(
                r#"events {{}} http {{
                    {family}_next_upstream invalid_header;
                    server {{
                        listen 127.0.0.1:9; root t;
                        location /inherit {{ {pass} }}
                        location /add {{
                            {pass}
                            {family}_next_upstream error;
                            {family}_next_upstream timeout;
                        }}
                        location /replace {{ {pass} {family}_next_upstream timeout; }}
                        location /off {{
                            {pass}
                            {family}_next_upstream invalid_header error;
                            {family}_next_upstream off;
                        }}
                    }}
                }} "#
            ))
            .unwrap();
            let locations = &config.sites[0].locations;
            // http's invalid_header is inherited when the location has no
            // directive of its own...
            assert_eq!(
                locations[0].app.as_ref().unwrap().test_next_upstream(),
                (false, false, false, true),
                "{family} inherit"
            );
            // ...the first local occurrence replaces it, repeated occurrences
            // at the same level accumulate (nginx bitmask setter)...
            assert_eq!(
                locations[1].app.as_ref().unwrap().test_next_upstream(),
                (true, true, false, false),
                "{family} accumulate"
            );
            assert_eq!(
                locations[2].app.as_ref().unwrap().test_next_upstream(),
                (false, true, false, false),
                "{family} replace"
            );
            // ...and `off` clears every bit.
            assert_eq!(
                locations[3].app.as_ref().unwrap().test_next_upstream(),
                (false, false, false, false),
                "{family} off"
            );
        }
        // invalid_header is a FastCGI/SCGI/uWSGI bit; memcached keeps its own
        // `invalid_response` token and must still reject invalid_header.
        let error = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; memcached_next_upstream invalid_header; }",
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("есть в nginx, у нас пока нет"), "{error}");
    }

    #[test]
    fn memcached_gzip_bind_keepalive_and_retry_policy_follow_nginx() {
        let bind = |ip: &str, port: u16| crate::proxy::ProxyBind {
            ip: ip.parse().unwrap(),
            port,
        };
        // Defaults: gzip_flag 0 (disabled), no bind, SO_KEEPALIVE off,
        // next_upstream "error timeout", no retry limits. nginx hardcodes
        // intercept_errors/intercept_404 for memcached (no directive).
        let default = config_with_location("location /a { memcached_pass 127.0.0.1:9; }").unwrap();
        let app = default.sites[0].locations[0].app.as_ref().unwrap();
        assert_eq!(
            app.test_memcached_settings(),
            (0, None, false, false, false, true, true)
        );
        assert_eq!(
            app.test_fastcgi_policy(),
            (false, Duration::ZERO, 0, true, true)
        );
        assert!(app.intercept_errors());

        let config = text_config(
            r#"events {} http {
                memcached_gzip_flag 8;
                memcached_bind 127.0.0.2;
                memcached_socket_keepalive on;
                memcached_next_upstream invalid_response not_found;
                memcached_next_upstream_timeout 1500ms;
                memcached_next_upstream_tries 3;
                server {
                    listen 127.0.0.1:9; root t;
                    location /inherit { memcached_pass 127.0.0.1:9; }
                    location /override {
                        memcached_pass 127.0.0.1:9;
                        memcached_gzip_flag 16;
                        memcached_bind [::1]:0;
                        memcached_socket_keepalive off;
                        memcached_next_upstream timeout;
                        memcached_next_upstream_timeout 2s;
                        memcached_next_upstream_tries 0;
                    }
                    location /off {
                        memcached_pass 127.0.0.1:9;
                        memcached_bind off;
                        memcached_next_upstream off;
                    }
                }
                server {
                    listen 127.0.0.1:9; root t;
                    memcached_gzip_flag 0;
                    memcached_bind 127.0.0.3:8123;
                    memcached_socket_keepalive off;
                    memcached_next_upstream error;
                    location /server { memcached_pass 127.0.0.1:9; }
                }
            }"#,
        )
        .unwrap();
        let first = &config.sites[0].locations;
        assert_eq!(
            first[0].app.as_ref().unwrap().test_memcached_settings(),
            (
                8,
                Some(bind("127.0.0.2", 0)),
                true,
                true,
                true,
                false,
                false
            )
        );
        assert_eq!(
            first[0].app.as_ref().unwrap().test_fastcgi_policy(),
            (false, Duration::from_millis(1500), 3, true, true)
        );
        assert_eq!(
            first[1].app.as_ref().unwrap().test_memcached_settings(),
            (16, Some(bind("::1", 0)), false, false, false, false, true)
        );
        assert_eq!(
            first[1].app.as_ref().unwrap().test_fastcgi_policy(),
            (false, Duration::from_secs(2), 0, true, true)
        );
        assert_eq!(
            first[2].app.as_ref().unwrap().test_memcached_settings(),
            (8, None, true, false, false, false, false)
        );
        let second = &config.sites[1].locations;
        assert_eq!(
            second[0].app.as_ref().unwrap().test_memcached_settings(),
            (
                0,
                Some(bind("127.0.0.3", 8123)),
                false,
                false,
                false,
                true,
                false
            )
        );
        assert_eq!(
            second[0].app.as_ref().unwrap().test_fastcgi_policy(),
            (false, Duration::from_millis(1500), 3, true, true)
        );

        // ngx_conf_set_bitmask_slot ORs repeated occurrences at one level.
        let repeated = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; \
             memcached_next_upstream error; memcached_next_upstream not_found; }",
        )
        .unwrap();
        assert_eq!(
            repeated.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_memcached_settings(),
            (0, None, false, false, true, true, false)
        );
        // nginx merges the off bit to a completely disabled bitmask, even if
        // further occurrences at the same level set other bits.
        let off_wins = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; \
             memcached_next_upstream error; memcached_next_upstream off; \
             memcached_next_upstream timeout; }",
        )
        .unwrap();
        assert_eq!(
            off_wins.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_memcached_settings(),
            (0, None, false, false, false, false, false)
        );

        // All open-source memcached_next_upstream tokens are accepted.
        for flags in [
            "error",
            "timeout",
            "invalid_response",
            "not_found",
            "error timeout invalid_response not_found",
            "off",
        ] {
            let result = config_with_location(&format!(
                "location /a {{ memcached_pass 127.0.0.1:9; memcached_next_upstream {flags}; }}"
            ));
            assert!(result.is_ok(), "{flags}: {:?}", result.err());
        }
        for flag in ["0", "0008", "8", "2147483648", "4294967295"] {
            let result = config_with_location(&format!(
                "location /a {{ memcached_pass 127.0.0.1:9; memcached_gzip_flag {flag}; }}"
            ));
            assert!(result.is_ok(), "{flag}: {:?}", result.err());
        }
        for directive in [
            "memcached_bind 127.0.0.1;",
            "memcached_bind 127.0.0.1:0;",
            "memcached_bind 127.0.0.1:65535;",
            "memcached_bind [::1];",
            "memcached_bind [::ffff:127.0.0.1];",
            "memcached_bind off;",
        ] {
            let result = config_with_location(&format!(
                "location /a {{ memcached_pass 127.0.0.1:9; {directive} }}"
            ));
            assert!(result.is_ok(), "{directive}: {:?}", result.err());
        }
        let parsed = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; memcached_bind [2001:db8::2]:65535; }",
        )
        .unwrap();
        assert_eq!(
            parsed.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_memcached_settings()
                .1,
            Some(bind("2001:db8::2", 65535))
        );
        let zero = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; memcached_gzip_flag 0; \
             memcached_next_upstream_timeout 0; memcached_next_upstream_tries 0; }",
        )
        .unwrap();
        assert_eq!(
            zero.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_memcached_settings(),
            (0, None, false, false, false, true, true)
        );

        for directive in [
            "memcached_gzip_flag;",
            "memcached_gzip_flag 8 16;",
            "memcached_gzip_flag -1;",
            "memcached_gzip_flag +8;",
            "memcached_gzip_flag 0x10;",
            "memcached_gzip_flag 1.5;",
            "memcached_gzip_flag on;",
            "memcached_gzip_flag 4294967296;",
            "memcached_gzip_flag 8; memcached_gzip_flag 16;",
            "memcached_bind;",
            "memcached_bind off extra;",
            "memcached_bind 127.0.0.1 transparent;",
            "memcached_bind 127.0.0.1 notransparent;",
            "memcached_bind 127.0.0.1 freebind;",
            "memcached_bind localhost;",
            "memcached_bind example.com:11211;",
            "memcached_bind $remote_addr;",
            "memcached_bind 127.0.0.1:$port;",
            "memcached_bind ::1;",
            "memcached_bind [::1;",
            "memcached_bind [::1]:;",
            "memcached_bind [::1]:65536;",
            "memcached_bind [127.0.0.1];",
            "memcached_bind 127.0.0.1:abc;",
            "memcached_bind 127.0.0.1:80:90;",
            "memcached_bind 127.0.0.1; memcached_bind off;",
            "memcached_bind off; memcached_bind 127.0.0.1;",
            "memcached_socket_keepalive;",
            "memcached_socket_keepalive on off;",
            "memcached_socket_keepalive maybe;",
            "memcached_socket_keepalive 1;",
            "memcached_socket_keepalive on; memcached_socket_keepalive off;",
            "memcached_next_upstream;",
            "memcached_next_upstream off error;",
            "memcached_next_upstream non_idempotent;",
            "memcached_next_upstream denied;",
            "memcached_next_upstream invalid_header;",
            "memcached_next_upstream http_500;",
            "memcached_next_upstream updating;",
            "memcached_next_upstream_timeout;",
            "memcached_next_upstream_timeout abc;",
            "memcached_next_upstream_timeout -1;",
            "memcached_next_upstream_timeout 1s; memcached_next_upstream_timeout 2s;",
            "memcached_next_upstream_tries;",
            "memcached_next_upstream_tries abc;",
            "memcached_next_upstream_tries -1;",
            "memcached_next_upstream_tries 1.5;",
            "memcached_next_upstream_tries 1 2;",
            "memcached_next_upstream_tries 1; memcached_next_upstream_tries 2;",
        ] {
            let result = config_with_location(&format!(
                "location /a {{ memcached_pass 127.0.0.1:9; {directive} }}"
            ));
            let error = result.err().map(|err| err.to_string()).unwrap_or_default();
            assert!(!error.is_empty(), "должно быть отклонено: {directive}");
        }
        let variable = config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; memcached_bind $remote_addr; }",
        )
        .unwrap_err()
        .to_string();
        assert!(variable.contains("memcached_bind"), "{variable}");
        assert!(variable.contains("переменные"), "{variable}");

        // The memcached slots live in http/server/location only, like nginx.
        for directive in [
            "memcached_gzip_flag 8;",
            "memcached_bind 127.0.0.2;",
            "memcached_socket_keepalive on;",
            "memcached_next_upstream_tries 1;",
        ] {
            let text = format!(
                "events {{}} http {{ upstream u {{ server 127.0.0.1:9; {directive} }} \
                 server {{ listen 127.0.0.1:9; location /a {{ memcached_pass u; }} }} }}"
            );
            assert!(
                text_config(&text).is_err(),
                "upstream must reject {directive}"
            );
        }
    }

    #[test]
    fn uwsgi_modifiers_inherit_override_and_validate() {
        let default = config_with_location("location /a { uwsgi_pass 127.0.0.1:9; }").unwrap();
        assert_eq!(
            default.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_modifiers(),
            (0, 0)
        );

        let config = text_config(
            r#"events {} http {
                uwsgi_modifier1 1;
                uwsgi_modifier2 2;
                server {
                    listen 127.0.0.1:9; root t;
                    location /inherit { uwsgi_pass 127.0.0.1:9; }
                    location /override {
                        uwsgi_modifier1 10;
                        uwsgi_modifier2 20;
                        uwsgi_pass 127.0.0.1:9;
                    }
                }
                server {
                    listen 127.0.0.1:9; root t;
                    uwsgi_modifier1 3;
                    uwsgi_modifier2 4;
                    location /srv { uwsgi_pass 127.0.0.1:9; }
                }
            }"#,
        )
        .unwrap();
        assert_eq!(
            config.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_modifiers(),
            (1, 2)
        );
        assert_eq!(
            config.sites[0].locations[1]
                .app
                .as_ref()
                .unwrap()
                .test_modifiers(),
            (10, 20)
        );
        assert_eq!(
            config.sites[1].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_modifiers(),
            (3, 4)
        );

        // 0..255 inclusive (ngx_conf_check_num_bounds), one argument, one
        // occurrence per context level.
        let edges = config_with_location(
            "location /a { uwsgi_modifier1 255; uwsgi_modifier2 0; uwsgi_pass 127.0.0.1:9; }",
        )
        .unwrap();
        assert_eq!(
            edges.sites[0].locations[0]
                .app
                .as_ref()
                .unwrap()
                .test_modifiers(),
            (255, 0)
        );
        for directive in [
            "uwsgi_modifier1;",
            "uwsgi_modifier1 256;",
            "uwsgi_modifier1 -1;",
            "uwsgi_modifier1 abc;",
            "uwsgi_modifier1 1.5;",
            "uwsgi_modifier1 1 2;",
            "uwsgi_modifier1 1; uwsgi_modifier1 2;",
            "uwsgi_modifier2;",
            "uwsgi_modifier2 256;",
            "uwsgi_modifier2 -1;",
            "uwsgi_modifier2 abc;",
            "uwsgi_modifier2 1.5;",
            "uwsgi_modifier2 1 2;",
            "uwsgi_modifier2 1; uwsgi_modifier2 2;",
        ] {
            let error = config_with_location(&format!(
                "location /a {{ uwsgi_pass 127.0.0.1:9; {directive} }}"
            ))
            .unwrap_err()
            .to_string();
            assert!(!error.is_empty(), "{directive}");
        }
        // The modifiers are uWSGI-only slots.
        for directive in ["fastcgi_modifier1 1;", "scgi_modifier2 1;"] {
            let pass = if directive.starts_with("fastcgi") {
                "fastcgi_pass 127.0.0.1:9;"
            } else {
                "scgi_pass 127.0.0.1:9;"
            };
            let error = config_with_location(&format!("location /a {{ {pass} {directive} }}"))
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("есть в nginx, у нас пока нет"),
                "{directive}: {error}"
            );
        }
    }

    #[test]
    fn fastcgi_error_page_is_carried_for_app_locations() {
        let config = text_config(
            r#"events {} http {
                error_page 404 /http-404.html;
                server {
                    listen 127.0.0.1:9; root t;
                    error_page 500 /srv-500.html;
                    location /a { fastcgi_pass 127.0.0.1:9; }
                    location /b { error_page 502 /loc-502.html; fastcgi_pass 127.0.0.1:9; }
                    location /c { root other; fastcgi_pass 127.0.0.1:9; }
                }
            }"#,
        )
        .unwrap();
        // http error_page inherited by the server and carried on the app
        // location Files, together with the server-level entry.
        let files = config.sites[0].locations[0]
            .files
            .as_ref()
            .expect("app location with root has Files");
        assert_eq!(
            files.error_page.get(&404).map(String::as_str),
            Some("/http-404.html")
        );
        assert_eq!(
            files.error_page.get(&500).map(String::as_str),
            Some("/srv-500.html")
        );
        assert_eq!(files.error_page.get(&502), None);

        // A location-level error_page replaces the inherited server list.
        let files = config.sites[0].locations[1].files.as_ref().unwrap();
        assert_eq!(
            files.error_page.get(&502).map(String::as_str),
            Some("/loc-502.html")
        );
        assert_eq!(files.error_page.get(&500), None);
        assert_eq!(files.error_page.get(&404), None);

        // Own root is still allowed with an inherited error_page.
        let files = config.sites[0].locations[2].files.as_ref().unwrap();
        assert!(matches!(files.base, FileBase::Root(_)));
        assert_eq!(files.error_page.len(), 2);

        // The same rules as static error_page: unsafe paths / "=code" /
        // absolute redirects are rejected.
        for bad in [
            "fastcgi_pass 127.0.0.1:9; error_page 404 /../x;",
            "fastcgi_pass 127.0.0.1:9; error_page 404 ../x;",
            "fastcgi_pass 127.0.0.1:9; error_page 404 =200 /x.html;",
            "fastcgi_pass 127.0.0.1:9; error_page 404 http://example.test/x;",
        ] {
            assert!(
                config_with_location(&format!("location /a {{ {bad} }}")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn relative_include_uses_main_config_directory_and_prefers_it_over_including_file() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("conf");
        std::fs::create_dir_all(conf.join("nested")).unwrap();
        std::fs::write(
            conf.join("nginx.conf"),
            "events {}\nhttp { server { listen 127.0.0.1:9; root t; include outer.conf; location / {} } }\n",
        )
        .unwrap();
        std::fs::write(conf.join("outer.conf"), "include nested/inner.conf;\n").unwrap();
        std::fs::write(
            conf.join("nested").join("inner.conf"),
            "include shared.conf;\n",
        )
        .unwrap();
        // Both candidates exist: nginx uses the prefix-relative one, not the
        // file that contains the include directive.
        std::fs::write(conf.join("shared.conf"), "keepalive_timeout 11s;\n").unwrap();
        std::fs::write(
            conf.join("nested").join("shared.conf"),
            "keepalive_timeout 22s;\n",
        )
        .unwrap();

        let config = load(&conf.join("nginx.conf")).unwrap();
        assert_eq!(
            config.sites[0].locations[0].reply.keepalive_timeout,
            Duration::from_secs(11),
            "prefix-relative include must win over the including directory"
        );
    }

    #[test]
    fn relative_include_falls_back_to_including_directory_for_legacy_nested_paths() {
        let dir = tempfile::tempdir().unwrap();
        let api = dir.path().join("conf.d").join("api");
        let common = dir.path().join("conf.d").join("common");
        std::fs::create_dir_all(&api).unwrap();
        std::fs::create_dir_all(&common).unwrap();
        std::fs::write(
            dir.path().join("nginx.conf"),
            "events {}\nhttp { server { listen 127.0.0.1:9; root t; include conf.d/api/*.conf; location / {} } }\n",
        )
        .unwrap();
        // COMPAT-01's nested form: the prefix-relative candidate
        // (<root>/../common/headers.inc) does not exist, so the legacy
        // including-file directory is tried.
        std::fs::write(
            api.join("10-proxy.conf"),
            "include ../common/headers.inc;\n",
        )
        .unwrap();
        std::fs::write(common.join("headers.inc"), "keepalive_timeout 13s;\n").unwrap();

        let config = load(&dir.path().join("nginx.conf")).unwrap();
        assert_eq!(
            config.sites[0].locations[0].reply.keepalive_timeout,
            Duration::from_secs(13)
        );
    }

    #[test]
    fn debian_fastcgi_snippet_and_stock_param_files_load() {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("conf");
        std::fs::create_dir_all(conf.join("snippets")).unwrap();
        std::fs::create_dir_all(conf.join("stock")).unwrap();
        std::fs::write(
            conf.join("nginx.conf"),
            r#"
            worker_shutdown_timeout 5s;
            events { worker_connections 8; }
            http {
                server {
                    listen 127.0.0.1:9;
                    root /var/www/html;
                    index index.php index.html;
                    location ~ \.php$ {
                        include snippets/fastcgi-php.conf;
                        fastcgi_pass 127.0.0.1:9;
                    }
                    location /stock/ {
                        include stock/fastcgi_params;
                        fastcgi_pass 127.0.0.1:9;
                    }
                }
            }
            "#,
        )
        .unwrap();
        std::fs::write(
            conf.join("snippets").join("fastcgi-php.conf"),
            include_str!("../../tests/php_fpm/conf/debian-12/snippets/fastcgi-php.conf"),
        )
        .unwrap();
        std::fs::write(
            conf.join("fastcgi.conf"),
            include_str!("../../tests/php_fpm/conf/debian-12/fastcgi.conf"),
        )
        .unwrap();
        std::fs::write(
            conf.join("stock").join("fastcgi_params"),
            include_str!("../../tests/php_fpm/conf/nginx-stable/fastcgi_params"),
        )
        .unwrap();

        // The snippet's `include fastcgi.conf;` must resolve against conf/,
        // not snippets/. Stock Debian fastcgi.conf and nginx:stable
        // fastcgi_params must both pass variable/template validation.
        let config = load(&conf.join("nginx.conf")).unwrap();
        assert!(config.sites[0].locations[0].app.is_some());
        assert!(config.sites[0].locations[1].app.is_some());
    }

    #[test]
    fn proxy_error_retry_rate_policy_inherits_overrides_and_validates() {
        // Defaults: interception/abort-ignore/force-ranges off, no retry
        // budget limits, no rate limit; nginx next_upstream defaults are
        // error timeout (invalid_header is a separate default-off flag).
        let default =
            config_with_location("location /a { proxy_pass http://127.0.0.1:9; }").unwrap();
        let proxy = default.sites[0].locations[0].proxy.as_ref().unwrap();
        assert!(!proxy.intercept_errors);
        assert!(!proxy.ignore_client_abort);
        assert!(!proxy.force_ranges);
        assert_eq!(proxy.next_upstream_timeout, Duration::ZERO);
        assert_eq!(proxy.next_upstream_tries, 0);
        assert_eq!(proxy.limit_rate, 0);
        assert!(proxy.next_error && proxy.next_timeout);
        assert!(!proxy.next_invalid_header && proxy.next_status.is_empty());

        let config = text_config(
            r#"events {} http {
                proxy_intercept_errors on;
                proxy_ignore_client_abort on;
                proxy_force_ranges on;
                proxy_next_upstream_timeout 1500ms;
                proxy_next_upstream_tries 3;
                proxy_limit_rate 2k;
                proxy_next_upstream error timeout invalid_header http_500 http_503;
                server {
                    listen 127.0.0.1:9; root t;
                    location /inherit { proxy_pass http://127.0.0.1:9; }
                    location /override {
                        proxy_intercept_errors off;
                        proxy_ignore_client_abort off;
                        proxy_force_ranges off;
                        proxy_next_upstream_timeout 2s;
                        proxy_next_upstream_tries 1;
                        proxy_limit_rate 0;
                        proxy_next_upstream off;
                        proxy_pass http://127.0.0.1:9;
                    }
                }
                server {
                    listen 127.0.0.1:9; root t;
                    proxy_intercept_errors off;
                    proxy_ignore_client_abort off;
                    proxy_force_ranges off;
                    proxy_next_upstream_timeout 0;
                    proxy_next_upstream_tries 0;
                    proxy_limit_rate 0;
                    location /server { proxy_pass http://127.0.0.1:9; }
                    location /back {
                        proxy_intercept_errors on;
                        proxy_ignore_client_abort on;
                        proxy_force_ranges on;
                        proxy_next_upstream_timeout 1m;
                        proxy_next_upstream_tries 7;
                        proxy_limit_rate 64k;
                        proxy_next_upstream error invalid_header http_404;
                        proxy_pass http://127.0.0.1:9;
                    }
                }
            }"#,
        )
        .unwrap();
        let inherit = config.sites[0].locations[0].proxy.as_ref().unwrap();
        assert!(inherit.intercept_errors && inherit.ignore_client_abort && inherit.force_ranges);
        assert_eq!(inherit.next_upstream_timeout, Duration::from_millis(1500));
        assert_eq!(inherit.next_upstream_tries, 3);
        assert_eq!(inherit.limit_rate, 2048);
        assert!(inherit.next_error && inherit.next_timeout && inherit.next_invalid_header);
        assert_eq!(inherit.next_status, vec![500, 503]);

        let over = config.sites[0].locations[1].proxy.as_ref().unwrap();
        assert!(!over.intercept_errors && !over.ignore_client_abort && !over.force_ranges);
        assert_eq!(over.next_upstream_timeout, Duration::from_secs(2));
        assert_eq!(over.next_upstream_tries, 1);
        assert_eq!(over.limit_rate, 0);
        assert!(!over.next_error && !over.next_timeout && !over.next_invalid_header);
        assert!(over.next_status.is_empty());

        let server = config.sites[1].locations[0].proxy.as_ref().unwrap();
        assert!(!server.intercept_errors && !server.ignore_client_abort && !server.force_ranges);
        assert_eq!(server.next_upstream_timeout, Duration::ZERO);
        assert_eq!(server.next_upstream_tries, 0);
        assert_eq!(server.limit_rate, 0);
        // next_upstream list itself was inherited from http.
        assert!(server.next_error && server.next_timeout && server.next_invalid_header);
        assert_eq!(server.next_status, vec![500, 503]);

        let back = config.sites[1].locations[1].proxy.as_ref().unwrap();
        assert!(back.intercept_errors && back.ignore_client_abort && back.force_ranges);
        assert_eq!(back.next_upstream_timeout, Duration::from_secs(60));
        assert_eq!(back.next_upstream_tries, 7);
        assert_eq!(back.limit_rate, 64 * 1024);
        assert!(back.next_error && !back.next_timeout && back.next_invalid_header);
        assert_eq!(back.next_status, vec![404]);

        for directive in [
            "proxy_intercept_errors;",
            "proxy_intercept_errors on off;",
            "proxy_intercept_errors maybe;",
            "proxy_intercept_errors on; proxy_intercept_errors off;",
            "proxy_ignore_client_abort;",
            "proxy_ignore_client_abort 1;",
            "proxy_ignore_client_abort off; proxy_ignore_client_abort on;",
            "proxy_force_ranges;",
            "proxy_force_ranges no;",
            "proxy_force_ranges on; proxy_force_ranges off;",
            "proxy_next_upstream_timeout;",
            "proxy_next_upstream_timeout abc;",
            "proxy_next_upstream_timeout -1;",
            "proxy_next_upstream_timeout 1x;",
            "proxy_next_upstream_timeout 10s 20s;",
            "proxy_next_upstream_timeout 1s; proxy_next_upstream_timeout 2s;",
            "proxy_next_upstream_tries;",
            "proxy_next_upstream_tries abc;",
            "proxy_next_upstream_tries -1;",
            "proxy_next_upstream_tries 1.5;",
            "proxy_next_upstream_tries 1 2;",
            "proxy_next_upstream_tries 1; proxy_next_upstream_tries 2;",
            "proxy_limit_rate;",
            "proxy_limit_rate off;",
            "proxy_limit_rate -1;",
            "proxy_limit_rate 1x;",
            "proxy_limit_rate $rate;",
            "proxy_limit_rate 1k 2k;",
            "proxy_limit_rate 1k; proxy_limit_rate 2k;",
            "proxy_next_upstream http_200;",
            "proxy_next_upstream http_600;",
            "proxy_next_upstream http_500x;",
            "proxy_next_upstream off error;",
        ] {
            let text = format!("location / {{ {directive} proxy_pass http://127.0.0.1:9; }}");
            assert!(
                config_with_location(&text).is_err(),
                "должно быть отклонено: {directive}"
            );
        }

        let accepted = config_with_location(
            "location / { proxy_limit_rate 1m; proxy_next_upstream invalid_header http_500 http_599; \
             proxy_next_upstream_tries 0; proxy_next_upstream_timeout 0; \
             proxy_pass http://127.0.0.1:9; }",
        )
        .unwrap();
        let proxy = accepted.sites[0].locations[0].proxy.as_ref().unwrap();
        assert_eq!(proxy.limit_rate, 1024 * 1024);
        assert!(proxy.next_invalid_header);
        assert_eq!(proxy.next_status, vec![500, 599]);
        assert!(!proxy.next_error && !proxy.next_timeout);
    }

    #[test]
    fn proxy_bind_and_socket_keepalive_inherit_override_and_validate() {
        let bind = |ip: &str, port: u16| {
            Some(crate::proxy::ProxyBindSpec::Literal(
                crate::proxy::ProxyBind {
                    ip: ip.parse().unwrap(),
                    port,
                },
            ))
        };

        // Defaults: OS-selected source address, SO_KEEPALIVE untouched.
        let default =
            config_with_location("location / { proxy_pass http://127.0.0.1:9; }").unwrap();
        let proxy = default.sites[0].locations[0].proxy.as_ref().unwrap();
        assert_eq!(proxy.bind, None);
        assert!(!proxy.socket_keepalive);

        let config = text_config(
            r#"events {} http {
                proxy_bind 127.0.0.2;
                proxy_socket_keepalive on;
                server {
                    listen 127.0.0.1:9; root t;
                    location /inherit { proxy_pass http://127.0.0.1:9; }
                    location /v6 {
                        proxy_bind [::1]:0;
                        proxy_pass http://127.0.0.1:9;
                    }
                    location /v6full {
                        proxy_bind [2001:db8::2]:65535;
                        proxy_pass http://127.0.0.1:9;
                    }
                }
                server {
                    listen 127.0.0.1:9; root t;
                    proxy_bind 127.0.0.3:8123;
                    proxy_socket_keepalive off;
                    location /server { proxy_pass http://127.0.0.1:9; }
                    location /off {
                        proxy_bind off;
                        proxy_socket_keepalive on;
                        proxy_pass http://127.0.0.1:9;
                    }
                    location /override {
                        proxy_bind 127.0.0.4:0;
                        proxy_pass http://127.0.0.1:9;
                    }
                }
            }"#,
        )
        .unwrap();
        let inherit = config.sites[0].locations[0].proxy.as_ref().unwrap();
        assert_eq!(inherit.bind, bind("127.0.0.2", 0));
        assert!(inherit.socket_keepalive);

        let v6 = config.sites[0].locations[1].proxy.as_ref().unwrap();
        assert_eq!(v6.bind, bind("::1", 0));
        assert!(v6.socket_keepalive, "флаг наследуется из http");

        let v6full = config.sites[0].locations[2].proxy.as_ref().unwrap();
        assert_eq!(v6full.bind, bind("2001:db8::2", 65535));

        let server = config.sites[1].locations[0].proxy.as_ref().unwrap();
        assert_eq!(server.bind, bind("127.0.0.3", 8123));
        assert!(!server.socket_keepalive);

        // `off` in a location cancels the inherited bind only there, while
        // the flag can be turned back on independently.
        let off = config.sites[1].locations[1].proxy.as_ref().unwrap();
        assert_eq!(off.bind, None);
        assert!(off.socket_keepalive);

        let over = config.sites[1].locations[2].proxy.as_ref().unwrap();
        assert_eq!(over.bind, bind("127.0.0.4", 0));
        assert!(!over.socket_keepalive, "флаг наследуется из server");

        // Explicit port 0 and 65535 are valid; a trailing/leading zero in a
        // decimal port is fine too. Bracketed IPv4-mapped IPv6 is IPv6.
        let accepted = config_with_location(
            "location /a { proxy_bind 127.0.0.1:0; proxy_pass http://127.0.0.1:9; } \
             location /b { proxy_bind 127.0.0.1:65535; proxy_pass http://127.0.0.1:9; } \
             location /c { proxy_bind [::ffff:127.0.0.1]; proxy_pass http://127.0.0.1:9; }",
        )
        .unwrap();
        assert_eq!(
            accepted.sites[0].locations[0].proxy.as_ref().unwrap().bind,
            bind("127.0.0.1", 0)
        );
        assert_eq!(
            accepted.sites[0].locations[1].proxy.as_ref().unwrap().bind,
            bind("127.0.0.1", 65535)
        );
        assert_eq!(
            accepted.sites[0].locations[2].proxy.as_ref().unwrap().bind,
            bind("::ffff:127.0.0.1", 0)
        );

        let transparent = config_with_location(
            "location / { proxy_bind 127.0.0.1 transparent; proxy_pass http://127.0.0.1:9; }",
        )
        .unwrap();
        assert!(
            transparent.sites[0].locations[0]
                .proxy
                .as_ref()
                .unwrap()
                .bind_transparent
        );

        let variable = config_with_location(
            "location / { proxy_bind $remote_addr; proxy_pass http://127.0.0.1:9; }",
        )
        .unwrap();
        assert!(matches!(
            variable.sites[0].locations[0].proxy.as_ref().unwrap().bind,
            Some(crate::proxy::ProxyBindSpec::Variable(_))
        ));
        let mixed = config_with_location(
            "location / { set $src 127.0.0.2; proxy_bind $src; proxy_pass http://127.0.0.1:9; }",
        )
        .unwrap();
        assert!(matches!(
            mixed.sites[0].locations[0].proxy.as_ref().unwrap().bind,
            Some(crate::proxy::ProxyBindSpec::Variable(_))
        ));

        for directive in [
            "proxy_bind;",
            "proxy_bind off extra;",
            "proxy_bind transparent;",
            "proxy_bind 127.0.0.1 notransparent;",
            "proxy_bind 127.0.0.1 accept_filter=dataready;",
            "proxy_bind 127.0.0.1 ipv6only=on;",
            "proxy_bind 127.0.0.1 freebind;",
            "proxy_bind 127.0.0.1 bind;",
            "proxy_bind 127.0.0.1 bogus;",
            "proxy_bind localhost;",
            "proxy_bind localhost:8080;",
            "proxy_bind example.com:80;",
            "proxy_bind $no_such_bind;",
            "proxy_bind 127.0.0.1:$port;",
            "proxy_bind 127.0.0.1:;",
            "proxy_bind 127.0.0.1:65536;",
            "proxy_bind 127.0.0.1:-1;",
            "proxy_bind 127.0.0.1:abc;",
            "proxy_bind 127.0.0.1:80x;",
            "proxy_bind 127.0.0.1:80:90;",
            "proxy_bind 127.0.0.256;",
            "proxy_bind 127.0.0;",
            "proxy_bind ::1;",
            "proxy_bind [::1;",
            "proxy_bind [::1]:;",
            "proxy_bind [::1]:65536;",
            "proxy_bind [127.0.0.1];",
            "proxy_bind 127.0.0.1; proxy_bind off;",
            "proxy_bind off; proxy_bind 127.0.0.1;",
            "proxy_socket_keepalive;",
            "proxy_socket_keepalive on off;",
            "proxy_socket_keepalive maybe;",
            "proxy_socket_keepalive 1;",
            "proxy_socket_keepalive on; proxy_socket_keepalive off;",
        ] {
            let text = format!("location / {{ {directive} proxy_pass http://127.0.0.1:9; }}");
            assert!(
                config_with_location(&text).is_err(),
                "должно быть отклонено: {directive}"
            );
        }

        // Duplicates are rejected at every context level; an inherited value
        // does not count as a local duplicate (covered above).
        for text in [
            "events {} http { proxy_bind 127.0.0.1; proxy_bind 127.0.0.2; \
             server { listen 127.0.0.1:9; } }",
            "events {} http { proxy_socket_keepalive on; proxy_socket_keepalive off; \
             server { listen 127.0.0.1:9; } }",
            "events {} http { server { listen 127.0.0.1:9; proxy_bind 127.0.0.1; \
             proxy_bind 127.0.0.2; } }",
            "events {} http { server { listen 127.0.0.1:9; proxy_socket_keepalive on; \
             proxy_socket_keepalive off; } }",
        ] {
            assert!(text_config(text).is_err(), "должен быть duplicate: {text}");
        }
    }

    #[test]
    fn http_core_switches_defaults_inheritance_and_overrides() {
        let default =
            text_config("events {} http { server { listen 127.0.0.1:9; root t; location / {} } }")
                .unwrap();
        let core = &default.sites[0].locations[0].reply.core;
        assert_eq!(core.server_tokens, ServerTokens::On);
        assert!(core.etag);
        assert_eq!(core.if_modified_since, IfModifiedSince::Exact);
        assert!(core.absolute_redirect);
        assert!(core.port_in_redirect);
        assert!(!core.server_name_in_redirect);
        assert!(!core.recursive_error_pages);
        assert_eq!(core.disable_symlinks, DisableSymlinks::Off);
        assert_eq!(core.disable_symlinks_from, None);
        assert!(core.merge_slashes);
        assert!(!core.underscores_in_headers);
        assert!(core.ignore_invalid_headers);
        assert!(core.chunked_transfer_encoding);

        let config = text_config(
            r#"
            events {}
            http {
                server_tokens off;
                etag off;
                if_modified_since before;
                absolute_redirect off;
                port_in_redirect off;
                server_name_in_redirect on;
                recursive_error_pages on;
                disable_symlinks on from=/var/www;
                merge_slashes off;
                underscores_in_headers on;
                ignore_invalid_headers off;
                chunked_transfer_encoding off;
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location /inherit { }
                    location /override {
                        server_tokens build;
                        etag on;
                        if_modified_since exact;
                        absolute_redirect on;
                        port_in_redirect on;
                        server_name_in_redirect off;
                        recursive_error_pages off;
                        disable_symlinks off;
                        chunked_transfer_encoding on;
                    }
                }
            }
            "#,
        )
        .unwrap();
        let site = &config.sites[0];
        // server.reply inherited all http-уровневые значения.
        assert_eq!(site.reply.core.server_tokens, ServerTokens::Off);
        assert!(!site.reply.core.etag);
        assert_eq!(site.reply.core.if_modified_since, IfModifiedSince::Before);
        assert!(!site.reply.core.absolute_redirect);
        assert!(!site.reply.core.port_in_redirect);
        assert!(site.reply.core.server_name_in_redirect);
        assert!(site.reply.core.recursive_error_pages);
        assert_eq!(site.reply.core.disable_symlinks, DisableSymlinks::On);
        assert_eq!(
            site.reply.core.disable_symlinks_from.as_deref(),
            Some(std::path::Path::new("/var/www"))
        );
        assert!(!site.reply.core.merge_slashes);
        assert!(site.reply.core.underscores_in_headers);
        assert!(!site.reply.core.ignore_invalid_headers);
        assert!(!site.reply.core.chunked_transfer_encoding);
        let inherit = site
            .locations
            .iter()
            .find(
                |loc| matches!(&loc.kind, LocationKind::Prefix { path, .. } if path == "/inherit"),
            )
            .unwrap();
        assert_eq!(inherit.reply.core, site.reply.core);
        let over = site
            .locations
            .iter()
            .find(
                |loc| matches!(&loc.kind, LocationKind::Prefix { path, .. } if path == "/override"),
            )
            .unwrap();
        let core = &over.reply.core;
        assert_eq!(core.server_tokens, ServerTokens::Build);
        assert!(core.etag);
        assert_eq!(core.if_modified_since, IfModifiedSince::Exact);
        assert!(core.absolute_redirect);
        assert!(core.port_in_redirect);
        assert!(!core.server_name_in_redirect);
        assert!(!core.recursive_error_pages);
        assert_eq!(core.disable_symlinks, DisableSymlinks::Off);
        assert_eq!(core.disable_symlinks_from, None);
        assert!(core.chunked_transfer_encoding);
        // http/server-only директивы наследуются в location, но не задаются там.
        assert!(!core.merge_slashes);
        assert!(core.underscores_in_headers);
        assert!(!core.ignore_invalid_headers);
    }

    #[test]
    fn http_core_switches_validate_values_contexts_and_duplicates() {
        let location = |body: &str| {
            format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {body} }} }} }}"
            )
        };
        for (body, needle) in [
            ("server_tokens maybe;", "server_tokens"),
            ("server_tokens on on;", "один аргумент"),
            ("server_tokens $host;", "server_tokens"),
            ("etag maybe;", "etag"),
            ("if_modified_since always;", "if_modified_since"),
            ("absolute_redirect yes;", "absolute_redirect"),
            ("port_in_redirect yes;", "port_in_redirect"),
            ("server_name_in_redirect yes;", "server_name_in_redirect"),
            ("recursive_error_pages yes;", "recursive_error_pages"),
            (
                "chunked_transfer_encoding yes;",
                "chunked_transfer_encoding",
            ),
            ("disable_symlinks maybe;", "disable_symlinks"),
            ("disable_symlinks off from=/x;", "from="),
            ("disable_symlinks on from=;", "from="),
            ("disable_symlinks on from=$document_root;", "переменными"),
            ("disable_symlinks on from=/x extra;", "disable_symlinks"),
        ] {
            let err = text_config(&location(body)).unwrap_err().to_string();
            assert!(err.contains(needle), "{body}: {err}");
        }
        // merge_slashes/underscores_in_headers/ignore_invalid_headers — только
        // http/server, в location должны отвергаться как «не в этом блоке».
        for body in [
            "merge_slashes off;",
            "underscores_in_headers on;",
            "ignore_invalid_headers off;",
        ] {
            let err = text_config(&location(body)).unwrap_err().to_string();
            assert!(err.contains("не в этом блоке"), "{body}: {err}");
        }
        for body in [
            "etag on; etag off;",
            "server_tokens on; server_tokens off;",
            "if_modified_since exact; if_modified_since before;",
            "absolute_redirect on; absolute_redirect off;",
            "port_in_redirect on; port_in_redirect off;",
            "server_name_in_redirect on; server_name_in_redirect off;",
            "recursive_error_pages on; recursive_error_pages off;",
            "disable_symlinks on; disable_symlinks off;",
            "chunked_transfer_encoding on; chunked_transfer_encoding off;",
        ] {
            let err = text_config(&location(body)).unwrap_err().to_string();
            assert!(err.contains("повторяется"), "{body}: {err}");
        }
        for body in [
            "merge_slashes on; merge_slashes off;",
            "underscores_in_headers on; underscores_in_headers off;",
            "ignore_invalid_headers on; ignore_invalid_headers off;",
        ] {
            let text = format!(
                "events {{}} http {{ {body} server {{ listen 127.0.0.1:9; root t; location / {{}} }} }}"
            );
            let err = text_config(&text).unwrap_err().to_string();
            assert!(err.contains("повторяется"), "{body}: {err}");
        }
        // Одинаковая директива на разных уровнях — наследование, не duplicate.
        let ok = text_config(
            "events {} http { etag off; server { listen 127.0.0.1:9; root t; etag on; location / { etag off; } } }",
        )
        .unwrap();
        assert!(!ok.sites[0].locations[0].reply.core.etag);
        let ok = text_config(
            "events {} http { server { listen 127.0.0.1:9; root t; location / { server_tokens build; } } }",
        )
        .unwrap();
        assert_eq!(
            ok.sites[0].locations[0].reply.core.server_tokens,
            ServerTokens::Build
        );

        // if_not_owner: на Unix принимается вместе с from=, на Windows —
        // явный reject (владелец symlink недоступен).
        let text = location("disable_symlinks if_not_owner from=/x;");
        match text_config(&text) {
            Ok(config) => {
                let _ = &config;
                #[cfg(unix)]
                {
                    let core = &config.sites[0].locations[0].reply.core;
                    assert_eq!(core.disable_symlinks, DisableSymlinks::IfNotOwner);
                    assert_eq!(
                        core.disable_symlinks_from.as_deref(),
                        Some(std::path::Path::new("/x"))
                    );
                }
                #[cfg(not(unix))]
                panic!("if_not_owner должен отвергаться вне Unix");
            }
            Err(err) => {
                #[cfg(unix)]
                panic!("неожиданная ошибка на Unix: {err}");
                #[cfg(not(unix))]
                assert!(err.to_string().contains("if_not_owner"), "{err}");
            }
        }
    }

    fn vars_req<'a>(
        http: &'a vars::HttpVars,
        uri: &str,
        args: &str,
        host: &str,
        remote_addr: &str,
    ) -> vars::Req<'a> {
        vars::Req::from_parts(
            vars::Parts {
                uri: uri.to_string(),
                args: args.to_string(),
                request_uri: uri.to_string(),
                host: host.to_string(),
                remote_addr: remote_addr.to_string(),
                scheme: "http".to_string(),
                method: "GET".to_string(),
                server_name: host.to_string(),
                ..vars::Parts::default()
            },
            hyper::HeaderMap::new(),
            http,
        )
    }

    /// `$arg_name` и `$arg_ip` одновременно получают переданное значение.
    fn arg_lookup(config: &Config, dest: &str, value: &str) -> String {
        let args = format!("name={value}&ip={value}");
        let mut req = vars_req(&config.http_vars, "/", &args, "example.test", "127.0.0.1");
        req.get(dest)
    }

    #[test]
    fn map_hostnames_priority_case_and_params_follow_nginx() {
        let config = text_config(
            r#"
            events {}
            http {
                map $arg_name $domains {
                    hostnames;
                    default miss;
                    Exact.Example exact;
                    *.example.com head;
                    *.deep.example.com deep;
                    foo.* tailfoo;
                    mail.* tailmail;
                    ~^MiXeD regex;
                    ~*^lower regex_ci;
                    \default escaped_default;
                }
                map $arg_name $dot {
                    hostnames;
                    default miss;
                    .example.net both;
                }
                map $arg_name $literal {
                    default miss;
                    *.example.com literal;
                }
                map $arg_name $hosts_key {
                    hostnames;
                    hostnames x;
                    volatile;
                }
                server { listen 127.0.0.1:9; root t; }
            }
            "#,
        )
        .unwrap();
        let maps = &config.http_vars.maps;
        assert!(maps[0].hostnames && !maps[0].volatile);
        assert_eq!(maps[0].default.as_static(), Some("miss"));
        assert!(maps[0].exact.iter().any(|(key, _)| key == "exact.example"));
        // `\default` is an ordinary exact key, not the special parameter.
        assert!(maps[0].exact.iter().any(|(key, _)| key == "default"));
        assert!(maps[0]
            .prefix_masks
            .iter()
            .any(|mask| mask.domain == "example.com" && !mask.apex));
        assert!(maps[0]
            .prefix_masks
            .iter()
            .any(|mask| mask.domain == "deep.example.com" && !mask.apex));
        assert!(maps[0]
            .suffix_masks
            .iter()
            .any(|(domain, _)| domain == "foo"));
        assert_eq!(maps[0].regexes.len(), 2);
        assert!(maps[1]
            .prefix_masks
            .iter()
            .any(|mask| mask.domain == "example.net" && mask.apex));
        // Without `hostnames`, a `*` is part of a literal exact key.
        assert!(maps[2].exact.iter().any(|(key, _)| key == "*.example.com"));
        assert!(maps[3].volatile);
        // `hostnames x;` is an exact mapping, not a bad special parameter.
        assert!(maps[3].exact.iter().any(|(key, _)| key == "hostnames"));

        let cases = [
            ("domains", "Exact.Example", "exact"),
            ("domains", "EXACT.EXAMPLE.", "exact"),
            ("domains", "a.example.com", "head"),
            ("domains", "A.EXAMPLE.COM.", "head"),
            ("domains", "a.deep.example.com", "deep"),
            ("domains", "deep.example.com", "head"),
            // `*.example.com` does not match the bare apex.
            ("domains", "example.com", "miss"),
            // hostnames map does not strip a port or other trailing data.
            ("domains", "a.example.com:8080", "miss"),
            ("domains", "foo.bar.baz", "tailfoo"),
            ("domains", "FOO.BAR", "tailfoo"),
            ("domains", "mail.example.org", "tailmail"),
            // A prefix mask beats a suffix mask regardless of lengths.
            ("domains", "mail.example.com", "head"),
            ("domains", "MiXeD", "regex"),
            ("domains", "LOWER-case", "regex_ci"),
            ("domains", "mixed", "miss"),
            // Wildcards are checked before regexes.
            ("domains", "MiXeD.example.com", "head"),
            ("domains", "default", "escaped_default"),
            ("dot", "example.net", "both"),
            ("dot", "a.example.net", "both"),
            ("dot", "EXAMPLE.NET.", "both"),
            ("dot", "a.example.net:80", "miss"),
            ("dot", "badexample.net", "miss"),
            ("literal", "*.EXAMPLE.COM", "literal"),
            ("literal", "a.example.com", "miss"),
            ("hosts_key", "Hostnames", "x"),
        ];
        for (dest, name, expected) in cases {
            assert_eq!(arg_lookup(&config, dest, name), expected, "{dest}: {name}");
        }
        assert!(arg_lookup(&config, "hosts_key", "other").is_empty());
    }

    #[test]
    fn map_parameters_and_hostname_patterns_are_validated() {
        let map_config = |body: &str| {
            text_config(&format!(
                "events {{}} http {{ map $arg_name $value {{ {body} }} server {{ listen 127.0.0.1:9; root t; }} }}"
            ))
        };
        for body in [
            "default a; default b;",
            "Foo bar; foo baz;",
            "hostnames; Foo bar; foo baz;",
            "hostnames; example.com a; .example.com b;",
            "hostnames; .example.com b; example.com a;",
            "hostnames; .example.com b; *.example.com a;",
            "hostnames; *.example.com a; .example.com b;",
            "hostnames; *.example.com a; *.example.com b;",
            "hostnames; foo.* a; FOO.* b;",
            "hostnames; *.*.example.com a;",
            "hostnames; a*b.example.com a;",
            "hostnames; *. a;",
            "hostnames; .* a;",
            "hostnames; foo..bar a;",
            "hostnames; * a;",
            "hostnames; a*b a;",
            "hostnames; *.example.* a;",
            "hostnames x y;",
            "volatile x y;",
            "unknown_param;",
            "default;",
            "default a b;",
            "foo bar baz;",
        ] {
            assert!(map_config(body).is_err(), "{body}");
        }
        // nginx allows exact `example.com` together with `*.example.com`,
        // leading-dot shorthand, repeated switches, and escaped special keys.
        for body in [
            "hostnames; *.example.com a; example.com b;",
            "hostnames; hostnames; volatile; volatile; default miss; *.example.com a;",
            "hostnames; .example.net both;",
            "hostnames; \\default escaped;",
            "default miss; \\default escaped;",
            "hostnames; *.Example.COM A;",
            "hostnames; foo bar; hostnames; *.example.com b;",
        ] {
            assert!(map_config(body).is_ok(), "{body}");
        }
        // hostnames applies to following entries only: a wildcard-looking key
        // before it is a literal exact key (nginx source behaviour).
        let late = map_config("early.* literal; hostnames; *.example.com mask;").unwrap();
        let map = &late.http_vars.maps[0];
        assert!(map.exact.iter().any(|(key, _)| key == "early.*"));
        assert!(map
            .prefix_masks
            .iter()
            .any(|mask| mask.domain == "example.com"));
        let mut req = vars_req(&late.http_vars, "/", "name=early.*", "t", "127.0.0.1");
        assert_eq!(req.get("value"), "literal");
        let mut req = vars_req(&late.http_vars, "/", "name=a.example.com", "t", "127.0.0.1");
        assert_eq!(req.get("value"), "mask");
    }

    #[test]
    fn geo_ranges_match_inclusive_boundaries_and_nginx_overlap_semantics() {
        let config = text_config(
            r#"
            events {}
            http {
                geo $arg_ip $range_geo {
                    ranges;
                    default out;
                    10.0.0.0-10.0.0.9 block;
                    10.0.0.5-10.0.0.6 inner;
                    10.0.0.10-10.0.0.11 adjacent;
                    10.0.0.20-10.0.0.20 single;
                    10.0.0.30-10.0.0.40 dup1;
                    10.0.0.30-10.0.0.40 dup2;
                }
                geo $arg_ip $cidr_geo {
                    default out;
                    10.0.0.0/8 ten;
                    10.1.0.0/16 one;
                    10.1.2.0/24 two;
                    10.1.2.0/24 two_last;
                    10.1.2.3/32 host;
                    2001:db8::/32 v6;
                    2001:db8:1::/48 v6deep;
                }
                geo $arg_ip $default_first { default D; 0.0.0.0/0 Z; }
                geo $arg_ip $default_last { 0.0.0.0/0 Z; default D; }
                geo $arg_ip $v6only { ::/0 V6ALL; }
                server { listen 127.0.0.1:9; root t; }
            }
            "#,
        )
        .unwrap();
        let range = &config.http_vars.geos[0];
        assert!(range.ranges_mode && range.rules.is_empty());
        assert_eq!(range.default.as_static(), Some("out"));
        // [0,9] split by [5,6], then the duplicate [30,40] replaced the value.
        let starts: Vec<u32> = range
            .ranges
            .iter()
            .map(|item| u32::from(item.start))
            .collect();
        let ends: Vec<u32> = range
            .ranges
            .iter()
            .map(|item| u32::from(item.end))
            .collect();
        assert_eq!(
            starts,
            vec![
                u32::from(Ipv4Addr::new(10, 0, 0, 0)),
                u32::from(Ipv4Addr::new(10, 0, 0, 5)),
                u32::from(Ipv4Addr::new(10, 0, 0, 7)),
                u32::from(Ipv4Addr::new(10, 0, 0, 10)),
                u32::from(Ipv4Addr::new(10, 0, 0, 20)),
                u32::from(Ipv4Addr::new(10, 0, 0, 30)),
            ]
        );
        assert_eq!(
            ends,
            vec![
                u32::from(Ipv4Addr::new(10, 0, 0, 4)),
                u32::from(Ipv4Addr::new(10, 0, 0, 6)),
                u32::from(Ipv4Addr::new(10, 0, 0, 9)),
                u32::from(Ipv4Addr::new(10, 0, 0, 11)),
                u32::from(Ipv4Addr::new(10, 0, 0, 20)),
                u32::from(Ipv4Addr::new(10, 0, 0, 40)),
            ]
        );
        for (ip, expected) in [
            ("10.0.0.0", "block"),
            ("10.0.0.4", "block"),
            ("10.0.0.5", "inner"),
            ("10.0.0.6", "inner"),
            ("10.0.0.7", "block"),
            ("10.0.0.9", "block"),
            ("10.0.0.10", "adjacent"),
            ("10.0.0.11", "adjacent"),
            ("10.0.0.12", "out"),
            ("10.0.0.19", "out"),
            ("10.0.0.20", "single"),
            ("10.0.0.21", "out"),
            ("10.0.0.30", "dup2"),
            ("10.0.0.40", "dup2"),
            ("10.0.0.41", "out"),
            // Ranges mode is IPv4-only in nginx; non-mapped IPv6 is default.
            ("2001:db8::1", "out"),
            ("::ffff:10.0.0.5", "inner"),
            ("not-an-ip", "out"),
        ] {
            assert_eq!(
                arg_lookup(&config, "range_geo", ip),
                expected,
                "range_geo: {ip}"
            );
        }
        for (ip, expected) in [
            ("10.9.9.9", "ten"),
            ("10.1.9.9", "one"),
            ("10.1.2.9", "two_last"),
            ("10.1.2.3", "host"),
            ("2001:db8:ffff::1", "v6"),
            ("2001:db8:1::1", "v6deep"),
            ("2001:db9::1", "out"),
            ("192.0.2.1", "out"),
            ("::ffff:10.1.2.9", "two_last"),
            ("garbage", "out"),
        ] {
            assert_eq!(
                arg_lookup(&config, "cidr_geo", ip),
                expected,
                "cidr_geo: {ip}"
            );
        }
        // A later explicit /0 overrides default for IPv4 only; a later
        // default replaces an earlier explicit /0 for both families.
        assert_eq!(arg_lookup(&config, "default_first", "1.2.3.4"), "Z");
        assert_eq!(arg_lookup(&config, "default_first", "2001:db8::1"), "D");
        assert_eq!(arg_lookup(&config, "default_last", "1.2.3.4"), "D");
        assert_eq!(arg_lookup(&config, "default_last", "2001:db8::1"), "D");
        assert_eq!(arg_lookup(&config, "v6only", "2001:db8::1"), "V6ALL");
        assert_eq!(arg_lookup(&config, "v6only", "1.2.3.4"), "");
    }

    #[test]
    fn geo_rejects_invalid_ranges_modes_and_overlaps() {
        let geo_config = |body: &str| {
            text_config(&format!(
                "events {{}} http {{ geo $arg_ip $value {{ {body} }} server {{ listen 127.0.0.1:9; root t; }} }}"
            ))
        };
        for body in [
            "default out; ranges; 10.0.0.0-10.0.0.1 a;",
            "10.0.0.0/8 a; ranges; 10.0.0.0-10.0.0.1 b;",
            "ranges; 10.0.0.0/8 a;",
            "10.0.0.0-10.0.0.5 a;",
            "ranges; 10.0.0.5-10.0.0.1 a;",
            "ranges; 10.0.0.0- a;",
            "ranges; 10.0.0.0-10.0.0.256 a;",
            "ranges; 2001:db8::1-2001:db8::2 a;",
            "ranges; 10.0.0.0-10.0.0.10 a; 10.0.0.5-10.0.0.20 b;",
            "ranges; 10.0.0.5-10.0.0.6 a; 10.0.0.0-10.0.0.10 b;",
            "ranges; 10.0.0.0-10.0.0.1 a; 10.0.0.2-10.0.0.3 b; 10.0.0.0-10.0.0.3 c;",
            "ranges; default;",
            "proxy_recursive;",
            "hostnames;",
            "delete 10.0.0.0/8;",
            "ranges; 10.0.0.0-10.0.0.1;",
        ] {
            assert!(geo_config(body).is_err(), "{body}");
        }
        // In ranges mode nginx accepts duplicate default (later wins),
        // repeated `ranges`, and `volatile`.
        let config =
            geo_config("volatile; ranges; ranges; default old; default new; 10.0.0.0-10.0.0.1 a;")
                .unwrap();
        let geo = &config.http_vars.geos[0];
        assert!(geo.ranges_mode && geo.volatile);
        assert_eq!(arg_lookup(&config, "value", "10.0.0.1"), "a");
        assert_eq!(arg_lookup(&config, "value", "10.0.0.2"), "new");
        let proxied =
            geo_config("proxy 127.0.0.1; proxy_recursive on; 10.0.0.0/8 ten; default out;")
                .unwrap();
        assert_eq!(proxied.http_vars.geos[0].proxies.len(), 1);
        assert!(proxied.http_vars.geos[0].proxy_recursive);
        let deleted =
            geo_config("10.0.0.0/8 ten; 10.1.0.0/16 one; delete 10.0.0.0/8; default out;").unwrap();
        assert_eq!(deleted.http_vars.geos[0].rules.len(), 1);
    }

    #[test]
    fn map_geo_and_split_include_entries_relative_to_prefix_and_including_file() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let conf = root.join("nginx.conf");
        std::fs::create_dir_all(root.join("conf.d/nested")).unwrap();
        std::fs::create_dir_all(root.join("conf.d/local")).unwrap();
        std::fs::create_dir_all(root.join("nested")).unwrap();
        std::fs::write(
            &conf,
            r#"
            events {}
            http {
                map $arg_name $inc_map { include conf.d/map.conf; }
                geo $arg_ip $inc_geo { include conf.d/geo.conf; }
                split_clients $arg_k $inc_split { include conf.d/split.conf; }
                server { listen 127.0.0.1:9; root t; }
            }
            "#,
        )
        .unwrap();
        std::fs::write(
            root.join("conf.d/map.conf"),
            "include nested/map-extra.conf;\ninclude local/only.conf;\ndefault miss;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("nested/map-extra.conf"),
            "hostnames;\n*.example.com prefix_extra;\n",
        )
        .unwrap();
        // Same nested name relative to the including file must not win over
        // the prefix-relative candidate.
        std::fs::write(
            root.join("conf.d/nested/map-extra.conf"),
            "hostnames;\n*.example.com decoy;\n",
        )
        .unwrap();
        std::fs::write(root.join("conf.d/local/only.conf"), "exact.test exact;\n").unwrap();
        // geo.conf -> geo-extra.conf falls back to the including directory;
        // geo-extra.conf -> geo-more.conf falls back once more.
        std::fs::write(
            root.join("conf.d/geo.conf"),
            "ranges;\ninclude geo-extra.conf;\ndefault out;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("conf.d/geo-extra.conf"),
            "include geo-more.conf;\n",
        )
        .unwrap();
        std::fs::write(
            root.join("conf.d/geo-more.conf"),
            "10.0.0.0-10.0.0.5 inc;\n",
        )
        .unwrap();
        std::fs::write(root.join("conf.d/split.conf"), "50% one;\n* two;\n").unwrap();
        let config = load(&conf).unwrap();
        assert_eq!(arg_lookup(&config, "inc_map", "exact.test"), "exact");
        assert_eq!(
            arg_lookup(&config, "inc_map", "a.example.com"),
            "prefix_extra"
        );
        assert_eq!(arg_lookup(&config, "inc_map", "EXAMPLE.COM"), "miss");
        assert_eq!(arg_lookup(&config, "inc_geo", "10.0.0.0"), "inc");
        assert_eq!(arg_lookup(&config, "inc_geo", "10.0.0.5"), "inc");
        assert_eq!(arg_lookup(&config, "inc_geo", "10.0.0.6"), "out");
        let mut req = vars_req(&config.http_vars, "/", "k=anything", "t", "127.0.0.1");
        let picked = req.get("inc_split");
        assert!(picked == "one" || picked == "two", "{picked}");
    }

    #[test]
    fn include_inside_map_missing_and_cycles_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let conf = root.join("nginx.conf");
        std::fs::write(
            &conf,
            "events {} http { map $arg_name $v { include missing.conf; } server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        let err = load(&conf).unwrap_err().to_string();
        assert!(err.contains("missing.conf"), "{err}");
        std::fs::write(
            &conf,
            "events {} http { map $arg_name $v { include a.conf; } server { listen 127.0.0.1:9; root t; } }",
        )
        .unwrap();
        std::fs::write(root.join("a.conf"), "include b.conf;\n").unwrap();
        std::fs::write(root.join("b.conf"), "include a.conf;\n").unwrap();
        let err = load(&conf).unwrap_err().to_string();
        assert!(err.contains("зациклен"), "{err}");
    }

    #[test]
    fn volatile_map_and_geo_recompute_while_regular_variables_cache() {
        let config = text_config(
            r#"
            events {}
            http {
                map $uri $cached_uri { default miss; /a A; /b B; }
                map $uri $volatile_uri { volatile; default miss; /a A; /b B; }
                map $changed $cached_changed { default miss; a A; b B; }
                map $changed $volatile_changed { volatile; default miss; a A; b B; }
                geo $arg_ip $cached_geo { default miss; 10.0.0.1 A; 10.0.0.2 B; }
                geo $arg_ip $volatile_geo { volatile; default miss; 10.0.0.1 A; 10.0.0.2 B; }
                server { listen 127.0.0.1:9; root t; set $changed a; }
            }
            "#,
        )
        .unwrap();
        let http = &config.http_vars;
        let mut req = vars_req(http, "/a", "ip=10.0.0.1", "t", "127.0.0.1");
        req.bind("changed", "a".to_string());
        assert_eq!(req.get("cached_uri"), "A");
        assert_eq!(req.get("volatile_uri"), "A");
        assert_eq!(req.get("cached_changed"), "A");
        assert_eq!(req.get("volatile_changed"), "A");
        assert_eq!(req.get("cached_geo"), "A");
        assert_eq!(req.get("volatile_geo"), "A");
        req.uri = "/b".to_string();
        req.args = "ip=10.0.0.2".to_string();
        req.bind("changed", "b".to_string());
        assert_eq!(req.get("cached_uri"), "A");
        assert_eq!(req.get("volatile_uri"), "B");
        assert_eq!(req.get("volatile_uri"), "B");
        assert_eq!(req.get("cached_changed"), "A");
        assert_eq!(req.get("volatile_changed"), "B");
        assert_eq!(req.get("cached_geo"), "A");
        assert_eq!(req.get("volatile_geo"), "B");
        // Every request gets a fresh cache.
        let mut next = vars_req(http, "/b", "ip=10.0.0.2", "t", "127.0.0.1");
        next.bind("changed", "b".to_string());
        assert_eq!(next.get("cached_uri"), "B");
        assert_eq!(next.get("cached_changed"), "B");
        assert_eq!(next.get("cached_geo"), "B");
    }

    #[test]
    fn volatile_map_recomputes_between_set_uses_in_one_script() {
        let config = text_config(
            r#"
            events {}
            http {
                map $changed $cached { default miss; a A; b B; }
                map $changed $volatile_changed { volatile; default miss; a A; b B; }
                server {
                    listen 127.0.0.1:9;
                    root t;
                    location / {
                        set $changed a;
                        set $cached_first $cached;
                        set $cached_before $cached;
                        set $volatile_first $volatile_changed;
                        set $changed b;
                        set $cached_second $cached;
                        set $volatile_second $volatile_changed;
                        return 200 "$cached_first,$cached_before,$cached_second,$volatile_first,$volatile_second";
                    }
                }
            }
            "#,
        )
        .unwrap();
        let mut req = vars_req(&config.http_vars, "/", "", "t", "127.0.0.1");
        let effect = vars::run_ops(&config.sites[0].locations[0].script, &mut req, false);
        assert!(
            matches!(effect, vars::Effect::Body { status: 200 }),
            "{effect:?}"
        );
        assert_eq!(req.body_text, "A,A,A,A,B");
    }

    #[tokio::test]
    async fn volatile_map_recomputes_after_rewrite_in_headers_and_body() {
        let config = text_config(
            r#"
            events {}
            http {
                map $uri $cached_uri { default miss; /start start; /next next; }
                map $uri $volatile_uri { volatile; default miss; /start start; /next next; }
                server {
                    listen 127.0.0.1:0;
                    root t;
                    location /start {
                        set $first "$cached_uri|$volatile_uri";
                        rewrite ^/start$ /next last;
                    }
                    location /next {
                        add_header X-First $first always;
                        add_header X-Cached $cached_uri always;
                        add_header X-Volatile $volatile_uri always;
                        return 200 "$cached_uri|$volatile_uri";
                    }
                }
            }
            "#,
        )
        .unwrap();
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = tokio_util::sync::CancellationToken::new();
        let stop = shutdown.clone();
        let serve = tokio::spawn(async move { server.serve(stop).await.unwrap() });
        let response = ask(
            addr,
            "GET /start HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("200"), "{response}");
        assert_eq!(body_of(&response), "start|next", "{response}");
        let lower = response.to_ascii_lowercase();
        assert!(lower.contains("x-first: start|start"), "{response}");
        assert!(lower.contains("x-cached: start"), "{response}");
        assert!(lower.contains("x-volatile: next"), "{response}");
        shutdown.cancel();
        serve.await.unwrap();
    }

    fn timeout_config(extra: &str) -> Config {
        text_config(&format!(
            "events {{ worker_connections 16; }} http {{ {extra} server {{ listen 127.0.0.1:0; root t; }} }}"
        ))
        .unwrap()
    }

    #[test]
    fn client_header_and_body_timeouts_stay_independent() {
        let defaults = timeout_config("");
        assert_eq!(defaults.header_timeout, Duration::from_secs(60));
        assert_eq!(defaults.body_timeout, Duration::from_secs(60));

        let body = timeout_config("client_body_timeout 120s;");
        assert_eq!(body.header_timeout, Duration::from_secs(60));
        assert_eq!(body.body_timeout, Duration::from_secs(120));

        let header = timeout_config("client_header_timeout 90s;");
        assert_eq!(header.header_timeout, Duration::from_secs(90));
        assert_eq!(header.body_timeout, Duration::from_secs(60));

        let both = timeout_config("client_header_timeout 30s; client_body_timeout 45s;");
        assert_eq!(both.header_timeout, Duration::from_secs(30));
        assert_eq!(both.body_timeout, Duration::from_secs(45));
    }

    #[test]
    fn rejects_whitespace_and_control_chars_in_proxy_pass_uri_and_mirror_path() {
        let cases = [
            (
                "proxy_pass \"http://127.0.0.1:9/a\\rb\";",
                "proxy_pass: путь",
            ),
            (
                "proxy_pass \"http://127.0.0.1:9/a\\nb\";",
                "proxy_pass: путь",
            ),
            ("proxy_pass \"http://127.0.0.1:9/a b\";", "proxy_pass: путь"),
            (
                "proxy_pass \"http://127.0.0.1:9/a\\tb\";",
                "proxy_pass: путь",
            ),
            ("mirror \"/a\\rb\";", "mirror:"),
            ("mirror \"/a\\nb\";", "mirror:"),
            ("mirror \"/a b\";", "mirror:"),
            ("mirror \"/a\\tb\";", "mirror:"),
        ];
        for (directive, needle) in cases {
            let text = format!(
                "events {{}} http {{ server {{ listen 127.0.0.1:9; root t; location / {{ {directive} }} }} }}"
            );
            let err = text_config(&text).unwrap_err();
            assert!(err.to_string().contains(needle), "{directive} -> {err}");
        }
    }

    #[test]
    fn short_nginx_directives_are_accepted() {
        let http = text_config(
            r#"
            pid logs/nginr.pid;
            events { worker_connections 8; }
            http {
                geo $remote_addr $from_lan {
                    proxy 127.0.0.1;
                    proxy_recursive on;
                    10.0.0.0/8 lan;
                    10.1.0.0/16 drop;
                    delete 10.1.0.0/16;
                    default wan;
                }
                server {
                    listen 127.0.0.1:9 backlog=128;
                    root t;
                    userid on;
                    userid_flags httponly secure;
                    location / {
                        ssi on;
                        ssi_silent_errors on;
                        ssi_last_modified on;
                        add_before_body /$uri;
                        mp4;
                        mp4_limit_rate 1k;
                        mp4_limit_rate_after 2k;
                        return 200 "$hostname $pid";
                    }
                }
                server {
                    listen [::1]:9 ipv6only=on backlog=64;
                    root t;
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(
            http.pid_file.as_deref(),
            Some(std::path::Path::new(".").join("logs/nginr.pid").as_path())
        );
        assert_eq!(http.listen_backlog, Some(128));
        assert_eq!(http.others[0].ipv6only, Some(true));
        assert_eq!(http.others[0].backlog, Some(64));
        let extra = &http.sites[0].locations[0].extra;
        assert!(extra.userid.flags.specified);
        assert!(extra.userid.flags.httponly);
        assert!(extra.userid.flags.secure);
        assert_eq!(extra.mp4_limit_rate, 1024);
        assert_eq!(extra.mp4_limit_rate_after, 2048);
        let body = &http.sites[0].locations[0].reply.body;
        assert!(body.ssi_silent_errors);
        assert!(body.ssi_last_modified);
        assert!(body.before_template.is_some());
        assert_eq!(http.http_vars.geos[0].rules.len(), 1);
        assert!(http.http_vars.geos[0].proxy_recursive);
        assert!(text_config(
            "pid a; pid b; events {} http { server { listen 127.0.0.1:9; root t; } }"
        )
        .unwrap_err()
        .to_string()
        .contains("pid повторяется"));
        assert!(
            text_config("events {} http { pid x; server { listen 127.0.0.1:9; root t; } }")
                .unwrap_err()
                .to_string()
                .contains("не в этом блоке")
        );
        assert!(text_config(
            "events {} http { server { listen 127.0.0.1:9 ipv6only=on; root t; } }"
        )
        .unwrap_err()
        .to_string()
        .contains("ipv6only"));
        let mail = text_config(
            "events {} mail { server { listen unix:/tmp/nginr-mail-short.sock; protocol imap; auth_http http://127.0.0.1:9/a; } }",
        )
        .unwrap();
        assert!(matches!(
            mail.mail.doors[0].listen,
            crate::mail::MailListen::Unix(_)
        ));
        let memcached = text_config(
            "events {} http { server { listen 127.0.0.1:9; location / { memcached_pass 127.0.0.1:9; memcached_buffering off; } } }",
        )
        .unwrap();
        assert!(!memcached.sites[0].locations[0]
            .app
            .as_ref()
            .unwrap()
            .test_buffering());
    }

    #[test]
    fn short_remainder_and_sendfile_are_accepted() {
        let config = text_config(
            "events {} http { sendfile on; sendfile_max_chunk 1m; ssi_min_file_chunk 2k; userid on; userid_mark A; userid_p3p 'CP=\"NOI ADM DEV PSAi COM NAV OUR OTRo STP IND DEM\"'; mp4_buffer_size 256k; mp4_max_buffer_size 2m; server { listen 127.0.0.1:9 reuseport rcvbuf=16k sndbuf=16k so_keepalive=30:10:3; root /tmp; location / { add_header X-Uid \"$uid_got:$uid_set\"; add_header X-Geo $geoip_country_code3; } } }",
        )
        .unwrap();
        assert!(config.sites[0].reply.core.sendfile);
        assert_eq!(config.sites[0].reply.core.sendfile_max_chunk, 1024 * 1024);
        assert_eq!(config.sites[0].reply.body.ssi_min_file_chunk, 2048);
        assert_eq!(config.sites[0].extra.userid.mark, Some('A'));
        assert!(config.sites[0].extra.userid.p3p.is_some());
        assert_eq!(config.sites[0].extra.mp4_buffer_size, 256 * 1024);
        assert_eq!(config.sites[0].extra.mp4_max_buffer_size, 2 * 1024 * 1024);
        assert!(config.listen_reuseport);
        assert_eq!(config.listen_rcvbuf, Some(16 * 1024));
        assert_eq!(config.listen_sndbuf, Some(16 * 1024));
        assert_eq!(
            config.listen_so_keepalive,
            Some(crate::config::KeepAlive::Timed {
                idle: Some(30),
                interval: Some(10),
                count: Some(3),
            })
        );
        assert!(
            config
                .warnings
                .iter()
                .all(|warning| !warning.contains("sendfile")),
            "{:?}",
            config.warnings
        );
        let maybe =
            text_config("events {} http { sendfile maybe; server { listen 127.0.0.1:9; } }")
                .unwrap_err()
                .to_string();
        assert!(maybe.contains("sendfile"), "{maybe}");
        let chunk = text_config(
            "events {} http { sendfile_max_chunk off; server { listen 127.0.0.1:9; } }",
        )
        .unwrap_err()
        .to_string();
        assert!(chunk.contains("sendfile_max_chunk"), "{chunk}");
        let default_valid =
            text_config("events {} http { server { listen 127.0.0.1:9; root /tmp; } }").unwrap();
        assert_eq!(
            default_valid.sites[0].reply.core.small_file_cache_valid,
            Some(std::time::Duration::from_millis(500))
        );
        let valid_off = text_config(
            "events {} http { small_file_cache_valid off; server { listen 127.0.0.1:9; root /tmp; } }",
        )
        .unwrap();
        assert_eq!(valid_off.sites[0].reply.core.small_file_cache_valid, None);
        let valid_1s = text_config(
            "events {} http { small_file_cache_valid 1s; server { listen 127.0.0.1:9; root /tmp; } }",
        )
        .unwrap();
        assert_eq!(
            valid_1s.sites[0].reply.core.small_file_cache_valid,
            Some(std::time::Duration::from_secs(1))
        );
        let valid_custom = text_config(
            "events {} http { small_file_cache_valid 2s; server { listen 127.0.0.1:9; root /tmp; location / { small_file_cache_valid 1s; } } }",
        )
        .unwrap();
        assert_eq!(
            valid_custom.sites[0].reply.core.small_file_cache_valid,
            Some(std::time::Duration::from_secs(2))
        );
        assert_eq!(
            valid_custom.sites[0].locations[0]
                .reply
                .core
                .small_file_cache_valid,
            Some(std::time::Duration::from_secs(1))
        );
        let valid_bad = text_config(
            "events {} http { small_file_cache_valid maybe; server { listen 127.0.0.1:9; } }",
        )
        .unwrap_err()
        .to_string();
        assert!(valid_bad.contains("small_file_cache_valid"), "{valid_bad}");
        let p3p = text_config(
            "events {} http { userid_p3p \"bad\r\nvalue\"; server { listen 127.0.0.1:9; } }",
        )
        .unwrap_err()
        .to_string();
        assert!(p3p.contains("userid_p3p"), "{p3p}");
    }

    #[test]
    fn acme_state_path_off_is_accepted() {
        let config = text_config(
            "events {} http { acme_issuer letsencrypt { uri https://127.0.0.1:9/dir; state_path off; accept_terms_of_service; } server { listen 127.0.0.1:9 ssl; server_name example.test; acme_certificate letsencrypt; ssl_certificate cert.pem; ssl_certificate_key key.pem; } }",
        );
        // Сертификаты могут отсутствовать: достаточно, что state_path off не отвергается как неизвестный синтаксис.
        match config {
            Ok(config) => {
                assert!(config.acme.iter().all(|job| job.state.is_none()));
            }
            Err(err) => {
                let text = err.to_string();
                assert!(
                    !text.contains("state_path") && !text.contains("неизвестная"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn mutated_config_text_does_not_panic() {
        let seeds = [
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; root .; } }",
            "http { server { listen 127.0.0.1:9; location / { return 200 \"ok\"; } } }",
            "stream { server { listen 127.0.0.1:9; return \"x\"; } }",
        ];
        let junk = ["", "{", "}", ";", "listen", "\0", "\"", "include x;"];
        for seed in seeds {
            for extra in junk {
                let text = format!("{seed}{extra}");
                let _ = text_config(&text);
            }
        }
    }
}
