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
    AuthEndpoint, AuthHttpHeader, Door as MailDoor, Protocol as MailProtocol,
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

const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MAX_INCLUDE_DEPTH: usize = 16;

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

fn read_file(
    path: &Path,
    prefix: &Path,
    stack: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<Vec<Stmt>, ConfigError> {
    if depth > MAX_INCLUDE_DEPTH {
        return Err(ConfigError::Invalid(format!(
            "include глубже {MAX_INCLUDE_DEPTH}: {}",
            path.display()
        )));
    }
    let meta = std::fs::metadata(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    if meta.len() > MAX_FILE_BYTES {
        return Err(ConfigError::Invalid(format!(
            "файл конфига больше {MAX_FILE_BYTES} байт: {}",
            path.display()
        )));
    }
    let canon = std::fs::canonicalize(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    if !stack.insert(canon.clone()) {
        return Err(ConfigError::Invalid(format!(
            "include зациклен ({})",
            path.display()
        )));
    }
    let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.display().to_string(),
        source,
    })?;
    let stmts = parse_source(path, &text, prefix, stack, depth)?;
    stack.remove(&canon);
    Ok(stmts)
}

fn parse_source(
    file: &Path,
    text: &str,
    prefix: &Path,
    stack: &mut HashSet<PathBuf>,
    depth: usize,
) -> Result<Vec<Stmt>, ConfigError> {
    let mut parser = Parser {
        file,
        prefix,
        text,
        index: 0,
        line: 1,
        stack,
        depth,
    };
    if text.starts_with('\u{feff}') {
        parser.index = '\u{feff}'.len_utf8();
    }
    let mut stmts = Vec::new();
    loop {
        parser.skip()?;
        if parser.eof() {
            break;
        }
        stmts.extend(parser.statement()?);
    }
    Ok(stmts)
}

struct Parser<'a> {
    file: &'a Path,
    /// Каталог верхнего конфига (в nginx этому соответствует префикс
    /// конфигурации). Относительные `include` ищутся здесь.
    prefix: &'a Path,
    text: &'a str,
    index: usize,
    line: usize,
    stack: &'a mut HashSet<PathBuf>,
    depth: usize,
}

enum Stmt {
    Dir {
        name: String,
        args: Vec<String>,
        file: String,
        line: usize,
    },
    Block {
        name: String,
        args: Vec<String>,
        body: Vec<Stmt>,
        file: String,
        line: usize,
    },
}

impl Parser<'_> {
    fn eof(&self) -> bool {
        self.index >= self.text.len()
    }

    fn rest(&self) -> &str {
        &self.text[self.index..]
    }

    fn skip(&mut self) -> Result<(), ConfigError> {
        loop {
            let rest = self.rest();
            if rest.is_empty() {
                return Ok(());
            }
            let ch = rest.chars().next().unwrap();
            if ch == '\n' {
                self.line += 1;
                self.index += ch.len_utf8();
                continue;
            }
            if ch.is_whitespace() {
                self.index += ch.len_utf8();
                continue;
            }
            if ch == '#' {
                if let Some(end) = rest.find('\n') {
                    self.index += end;
                } else {
                    self.index = self.text.len();
                }
                continue;
            }
            return Ok(());
        }
    }

    fn eat(&mut self, expected: char) -> bool {
        let rest = self.rest();
        if rest.starts_with(expected) {
            self.index += expected.len_utf8();
            if expected == '\n' {
                self.line += 1;
            }
            true
        } else {
            false
        }
    }

    fn statement(&mut self) -> Result<Vec<Stmt>, ConfigError> {
        let line = self.line;
        let file = self.file.display().to_string();
        let name = self.word()?;
        let mut args = Vec::new();
        loop {
            self.skip()?;
            if self.eof() {
                return Err(self.syntax(line, "ожидался ';'"));
            }
            if self.eat(';') {
                if name == "include" {
                    return self.include(&args, line);
                }
                return Ok(vec![Stmt::Dir {
                    name,
                    args,
                    file,
                    line,
                }]);
            }
            if self.eat('{') {
                let body = self.block(line)?;
                return Ok(vec![Stmt::Block {
                    name,
                    args,
                    body,
                    file,
                    line,
                }]);
            }
            args.push(self.word()?);
        }
    }

    fn block(&mut self, open_line: usize) -> Result<Vec<Stmt>, ConfigError> {
        let mut body = Vec::new();
        loop {
            self.skip()?;
            if self.eof() {
                return Err(self.syntax(open_line, "блок не закрыт"));
            }
            if self.eat('}') {
                return Ok(body);
            }
            body.extend(self.statement()?);
        }
    }

    fn include(&mut self, args: &[String], line: usize) -> Result<Vec<Stmt>, ConfigError> {
        let [spec] = args else {
            return Err(self.fail(line, "include: нужен один путь"));
        };
        let mut out = Vec::new();
        for path in
            expand_include(self.file, self.prefix, spec).map_err(|err| self.reline(line, err))?
        {
            out.extend(read_file(&path, self.prefix, self.stack, self.depth + 1)?);
        }
        Ok(out)
    }

    fn word(&mut self) -> Result<String, ConfigError> {
        self.skip()?;
        let line = self.line;
        let rest = self.rest();
        if rest.is_empty() {
            return Err(self.syntax(line, "ожидалось слово"));
        }
        let ch = rest.chars().next().unwrap();
        if ch == '"' {
            self.index += 1;
            return self.quoted(line, true);
        }
        if ch == '\'' {
            self.index += 1;
            return self.quoted(line, false);
        }
        let mut end = 0;
        let mut cursor = 0;
        while cursor < rest.len() {
            let ch = rest[cursor..].chars().next().unwrap();
            if ch == '$' && rest[cursor + 1..].starts_with('{') {
                let Some(close) = rest[cursor + 2..].find('}') else {
                    return Err(self.syntax(line, "ожидалась '}'"));
                };
                cursor += 2 + close + 1;
                end = cursor;
                continue;
            }
            if ch.is_whitespace() || matches!(ch, ';' | '{' | '}' | '#' | '"' | '\'') {
                break;
            }
            cursor += ch.len_utf8();
            end = cursor;
        }
        if end == 0 {
            return Err(self.syntax(line, "ожидалось слово"));
        }
        let word = rest[..end].to_string();
        self.index += end;
        Ok(word)
    }

    fn quoted(&mut self, line: usize, double: bool) -> Result<String, ConfigError> {
        let quote = if double { '"' } else { '\'' };
        let mut out = String::new();
        while !self.eof() {
            let ch = self.rest().chars().next().unwrap();
            self.index += ch.len_utf8();
            if ch == '\n' {
                self.line += 1;
            }
            if ch == quote {
                return Ok(out);
            }
            if double && ch == '\\' {
                let Some(esc) = self.rest().chars().next() else {
                    return Err(self.syntax(line, "оборванное экранирование"));
                };
                self.index += esc.len_utf8();
                if esc == '\n' {
                    self.line += 1;
                }
                let decoded = match esc {
                    '\\' => '\\',
                    '"' => '"',
                    'n' => '\n',
                    'r' => '\r',
                    't' => '\t',
                    '$' => '$',
                    '\'' => '\'',
                    _ => return Err(self.syntax(line, "неизвестное экранирование")),
                };
                out.push(decoded);
                continue;
            }
            out.push(ch);
        }
        Err(self.syntax(line, "строка не закрыта"))
    }

    fn syntax(&self, line: usize, message: &str) -> ConfigError {
        ConfigError::Parse(format!("{}:{line}: {message}", self.file.display()))
    }

    fn fail(&self, line: usize, message: &str) -> ConfigError {
        ConfigError::Invalid(format!("{}:{line}: {message}", self.file.display()))
    }

    fn reline(&self, line: usize, err: ConfigError) -> ConfigError {
        match err {
            ConfigError::Invalid(message) | ConfigError::Parse(message) => {
                ConfigError::Invalid(format!("{}:{line}: {message}", self.file.display()))
            }
            other => other,
        }
    }
}

fn expand_include(current: &Path, prefix: &Path, spec: &str) -> Result<Vec<PathBuf>, ConfigError> {
    let raw = Path::new(spec);
    if raw.is_absolute() {
        return expand_include_path(raw.to_path_buf(), spec);
    }
    // nginx resolves a relative `include` against the configuration prefix
    // (in nginr: the directory of the top-level config). Notably a Debian
    // `snippets/fastcgi-php.conf` ending in `include fastcgi.conf;` refers to
    // `<prefix>/fastcgi.conf`, not `<prefix>/snippets/fastcgi.conf`.
    let main = prefix.join(raw);
    match expand_include_path(main, spec) {
        Ok(paths) => Ok(paths),
        Err(main_err) => {
            // Legacy compatibility: nested relative includes (for example
            // `include ../common/headers.conf;` in a conf.d fragment) used to
            // resolve against the including file. Only fall back when the
            // prefix-relative candidate has no matches at all; existing files
            // under the prefix always win and the two locations are never
            // merged into one include.
            let base = current.parent().unwrap_or_else(|| Path::new("."));
            let local = expand_include_path(base.join(raw), spec);
            local.map_err(|_| main_err)
        }
    }
}

fn expand_include_path(path: PathBuf, spec: &str) -> Result<Vec<PathBuf>, ConfigError> {
    let name = path
        .file_name()
        .and_then(|name| name.to_str())
        .ok_or_else(|| ConfigError::Invalid(format!("include: путь {spec}")))?;
    if !name.contains('*') && !name.contains('?') {
        // Match the error produced by read_file for a missing file; this also
        // lets expand_include tell "not found" from a matched include.
        std::fs::metadata(&path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        return Ok(vec![path]);
    }
    if spec.matches(['*', '?']).count() != name.matches(['*', '?']).count() {
        return Err(ConfigError::Invalid(format!(
            "include: маска только в имени файла ({spec})"
        )));
    }
    let dir = path.parent().unwrap_or_else(|| Path::new("."));
    let mut matched = Vec::new();
    let entries = std::fs::read_dir(dir).map_err(|source| ConfigError::Read {
        path: dir.display().to_string(),
        source,
    })?;
    for entry in entries {
        let entry = entry.map_err(|source| ConfigError::Read {
            path: dir.display().to_string(),
            source,
        })?;
        let entry_name = entry.file_name();
        let Some(entry_name) = entry_name.to_str() else {
            continue;
        };
        if glob_match(name, entry_name) && entry.path().is_file() {
            matched.push(entry.path());
        }
    }
    matched.sort();
    if matched.is_empty() {
        return Err(ConfigError::Invalid(format!(
            "include ничего не нашёл ({spec})"
        )));
    }
    Ok(matched)
}

fn glob_match(pattern: &str, name: &str) -> bool {
    fn rec(pattern: &[u8], name: &[u8]) -> bool {
        let mut p = 0;
        let mut n = 0;
        while p < pattern.len() {
            match pattern[p] {
                b'?' => {
                    if n >= name.len() {
                        return false;
                    }
                    p += 1;
                    n += 1;
                }
                b'*' => {
                    if rec(&pattern[p + 1..], &name[n..]) {
                        return true;
                    }
                    if n >= name.len() {
                        return false;
                    }
                    n += 1;
                }
                other => {
                    if name.get(n) != Some(&other) {
                        return false;
                    }
                    p += 1;
                    n += 1;
                }
            }
        }
        n == name.len()
    }
    rec(pattern.as_bytes(), name.as_bytes())
}

struct Limits {
    connections: Option<u32>,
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
/// Контексты сверены с `directives.tsv` и исходниками nginx: `sendfile`,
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
        name: "sendfile",
        server: true,
        location: true,
    },
    CompatHint {
        name: "sendfile_max_chunk",
        server: true,
        location: true,
    },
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
/// распознана ради stock-конфигов, но ничего не настраивает (sendfile — именно
/// подсказка: сейчас используется vectored write).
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
        "sendfile" | "tcp_nopush" | "tcp_nodelay" => {
            if args.len() != 1 {
                return Err(placed.invalid(format!("{}: on или off", hint.name)));
            }
            on_off(args, placed, hint.name)?;
        }
        "sendfile_max_chunk" => {
            let [value] = args else {
                return Err(placed.invalid(format!("{}: один размер", hint.name)));
            };
            if value == "off" || parse_size(value).is_err() {
                return Err(placed.invalid(format!("{}: не размер ({value})", hint.name)));
            }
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

#[derive(Clone)]
struct Placed {
    file: String,
    line: usize,
}

impl Placed {
    fn invalid(&self, message: impl AsRef<str>) -> ConfigError {
        ConfigError::Invalid(format!("{}:{}: {}", self.file, self.line, message.as_ref()))
    }
}

fn build(stmts: Vec<Stmt>, base: &Path) -> Result<Config, ConfigError> {
    let mut limits = Limits {
        connections: None,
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
    let read_timeout = match (limits.header_timeout, limits.body_timeout) {
        (Some(header), Some(body)) => header.min(body),
        (Some(value), None) | (None, Some(value)) => value,
        (None, None) => Duration::from_secs(60),
    };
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
        max_header_bytes: in_range("заголовок", header, MIN_HEADER_BYTES, MAX_HEADER_BYTES)?,
        // nginx: `client_max_body_size 0` отключает проверку размера тела.
        // Внутри используем u64::MAX, чтобы все сравнения `len > max_body`
        // для запроса оставались корректными без особого случая.
        max_body_bytes,
        max_response_body_bytes,
        read_timeout: check_duration("таймаут чтения", read_timeout)?,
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
        serve_http,
        stream,
        mail,
        warnings,
        error_log,
    })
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
            return Err(placed.invalid("access_log: переменные в пути ещё не принимаются"));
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
    state: PathBuf,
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
    let mut state = None;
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
                    return Err(placed.invalid("state_path off ещё не принимается"));
                }
                state = Some(config_file(base, &value, &placed, name)?);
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
                        return Err(placed.invalid("challenge: эта проверка ещё не принимается"));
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
                    return Err(placed.invalid("account_key: этот ключ ещё не принимается"));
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
                    return Err(placed.invalid("common_name_in_csr ещё не принимается"));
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
                return Err(placed.invalid(format!("{name} ещё не принимается")));
            }
            other => return Err(reject(other)),
        }
    }
    if !terms {
        return Err(placed.invalid("нет accept_terms_of_service"));
    }
    let directory = directory.ok_or_else(|| placed.invalid("нет uri"))?;
    let state = state.unwrap_or_else(|| base.join(format!("acme_{name}")));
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
                return Err(placed.invalid("acme_certificate: этот ключ ещё не принимается"));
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
                let (addr, default_server, ssl, http2, quic, proxy_protocol) =
                    parse_listen(args, &placed)?;
                if let Some(existing) = server.listen {
                    if existing != addr
                        || server.ssl != ssl
                        || server.listen_http2 != http2
                        || server.listen_quic != quic
                        || server.listen_proxy_protocol != proxy_protocol
                    {
                        return Err(placed.invalid("listen задан по-разному"));
                    }
                } else {
                    server.listen = Some(addr);
                    server.ssl = ssl;
                    server.listen_http2 = http2;
                    server.listen_quic = quic;
                    server.listen_proxy_protocol = proxy_protocol;
                }
                if default_server {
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
            reply: finish_reply(&server.reply, &server.body),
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
    let server_reply = seal_reply(
        finish_reply(&server.reply, &server.body),
        server_files.as_ref(),
        &root_kind,
    );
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
            reply: server_reply.clone(),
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
                    reply: finish_reply(&location.reply, &location.body),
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
                    reply: finish_reply(&location.reply, &location.body),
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
                    reply: finish_reply(&location.reply, &location.body),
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
                    reply: finish_reply(&location.reply, &location.body),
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
            let reply = seal_reply(
                finish_reply(&location.reply, &location.body),
                Some(&files),
                &location.kind,
            );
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

fn parse_listen(
    args: &[String],
    placed: &Placed,
) -> Result<(SocketAddr, bool, bool, bool, bool, bool), ConfigError> {
    let Some(spec) = args.first() else {
        return Err(placed.invalid("listen без адреса"));
    };
    let mut default_server = false;
    let mut ssl = false;
    let mut http2 = false;
    let mut quic = false;
    let mut proxy_protocol = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "default_server" => default_server = true,
            "ssl" => ssl = true,
            "http2" => http2 = true,
            "quic" => quic = true,
            "proxy_protocol" => proxy_protocol = true,
            other => return Err(placed.invalid(format!("listen: параметр {other} не принимается"))),
        }
    }
    if proxy_protocol && (ssl || quic) {
        return Err(placed
            .invalid("listen proxy_protocol несовместим с ssl/quic/http3 (только plain HTTP)"));
    }
    Ok((
        parse_socket(spec).map_err(|err| placed.wrap(err))?,
        default_server,
        ssl,
        http2,
        quic,
        proxy_protocol,
    ))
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

fn ssl_cipher_suite(name: &str) -> Option<rustls::CipherSuite> {
    Some(match name {
        "ECDHE-ECDSA-AES128-GCM-SHA256" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
        }
        "ECDHE-ECDSA-AES256-GCM-SHA384" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
        }
        "ECDHE-ECDSA-CHACHA20-POLY1305" => {
            rustls::CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        }
        "ECDHE-RSA-AES128-GCM-SHA256" => rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        "ECDHE-RSA-AES256-GCM-SHA384" => rustls::CipherSuite::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        "ECDHE-RSA-CHACHA20-POLY1305" => {
            rustls::CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256
        }
        _ => return None,
    })
}

fn parse_ssl_ciphers(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::CipherPolicy, ConfigError> {
    parse_tls12_ciphers("ssl_ciphers", args, placed)
}

fn parse_tls12_ciphers(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::CipherPolicy, ConfigError> {
    let [text] = args else {
        return Err(placed.invalid(format!(
            "{name}: одно двоеточийное значение (OpenSSL-выражения не принимаются)"
        )));
    };
    if text.is_empty() {
        return Err(placed.invalid(format!(
            "{name} пуст; допустимы только точные TLS1.2-имена: {SSL_CIPHER_ALLOWLIST}; DHE-имена {SSL_DHE_SHIM:?} только SHIM+WARN"
        )));
    }
    let mut suites = Vec::new();
    let mut skipped_dhe = Vec::new();
    for token in text.split(':') {
        if token.is_empty() {
            return Err(placed.invalid(format!(
                "{name}: пустой токен; допустимы только точные TLS1.2-имена: {SSL_CIPHER_ALLOWLIST}"
            )));
        }
        if let Some(suite) = ssl_cipher_suite(token) {
            if !suites.contains(&suite) {
                suites.push(suite);
            }
            continue;
        }
        if let Some(name) = SSL_DHE_SHIM.iter().find(|name| **name == token) {
            if !skipped_dhe.contains(name) {
                skipped_dhe.push(*name);
            }
            continue;
        }
        return Err(placed.invalid(format!(
            "{name}: неизвестный или неподдерживаемый набор {token}; допустимы только точные TLS1.2-имена: {SSL_CIPHER_ALLOWLIST}; селекторы HIGH/DEFAULT/ALL, !/@/+/- и CBC/RC4/3DES не принимаются"
        )));
    }
    if suites.is_empty() {
        return Err(placed.invalid(format!(
            "{name}: не осталось ни одного поддерживаемого TLS1.2-набора (DHE отсутствует в ring); допустимы: {SSL_CIPHER_ALLOWLIST}"
        )));
    }
    Ok(crate::tls::CipherPolicy {
        suites,
        skipped_dhe,
    })
}

fn parse_ecdh_curve(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::CurveChoice, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(
            "ssl_ecdh_curve: нужна группа или список; допустимы X25519, prime256v1/P-256, secp384r1/P-384, auto",
        ));
    }
    let joined = args.join(":");
    if joined == "auto" {
        return Ok(crate::tls::CurveChoice::Auto);
    }
    let mut curves = Vec::new();
    for token in joined.split(':') {
        let curve = match token {
            "X25519" => crate::tls::Curve::X25519,
            "prime256v1" | "secp256r1" | "P-256" => crate::tls::Curve::P256,
            "secp384r1" | "P-384" => crate::tls::Curve::P384,
            "auto" => {
                return Err(
                    placed.invalid("ssl_ecdh_curve: auto нельзя смешивать с явными группами")
                );
            }
            other => {
                return Err(placed.invalid(format!(
                    "ssl_ecdh_curve: неизвестная или неподдерживаемая группа {other}; допустимы X25519, prime256v1/P-256, secp384r1/P-384, auto"
                )));
            }
        };
        if !curves.contains(&curve) {
            curves.push(curve);
        }
    }
    if curves.is_empty() {
        return Err(placed.invalid("ssl_ecdh_curve: пустой список групп"));
    }
    Ok(crate::tls::CurveChoice::Selected(curves))
}

fn parse_ocsp_cache(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::OcspCache, ConfigError> {
    let [text] = args else {
        return Err(placed.invalid("ssl_ocsp_cache: одна форма off|shared:name:size"));
    };
    if text == "off" {
        return Ok(crate::tls::OcspCache::Off);
    }
    if let Some(rest) = text.strip_prefix("shared:") {
        let Some((name, size)) = rest.rsplit_once(':') else {
            return Err(placed.invalid("ssl_ocsp_cache: форма shared:name:size"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(placed.invalid("ssl_ocsp_cache: имя зоны — [A-Za-z0-9_.-]+"));
        }
        let bytes = parse_size(size).map_err(|_| {
            placed.invalid(format!(
                "ssl_ocsp_cache: shared:name:size — не размер ({size})"
            ))
        })?;
        if bytes == 0 {
            return Err(placed.invalid("ssl_ocsp_cache: shared:name:size должен быть > 0"));
        }
        let bytes = usize::try_from(bytes)
            .map_err(|_| placed.invalid("ssl_ocsp_cache: shared:name:size слишком велик"))?;
        return Ok(crate::tls::OcspCache::Shared {
            name: name.to_string(),
            bytes,
        });
    }
    Err(placed.invalid(format!(
        "ssl_ocsp_cache: неизвестная форма {text}; допустимо off|shared:name:size"
    )))
}

fn check_ocsp_cache_zones<'a>(
    servers: impl IntoIterator<Item = &'a BuiltServer>,
) -> Result<(), ConfigError> {
    check_ocsp_cache_zone_sizes(
        servers
            .into_iter()
            .map(|server| &server.ssl_draft.ocsp_cache),
    )
}

fn check_ocsp_cache_zone_sizes<'a>(
    caches: impl IntoIterator<Item = &'a Option<crate::tls::OcspCache>>,
) -> Result<(), ConfigError> {
    let mut sizes = std::collections::BTreeMap::new();
    for cache in caches {
        let Some(crate::tls::OcspCache::Shared { name, bytes }) = cache else {
            continue;
        };
        match sizes.get(name) {
            Some(previous) if previous != bytes => {
                return Err(ConfigError::Invalid(
                    "ssl_ocsp_cache: одно имя зоны с разным размером".into(),
                ));
            }
            None => {
                sizes.insert(name.clone(), *bytes);
            }
            _ => {}
        }
    }
    Ok(())
}

fn parse_session_cache(
    args: &[String],
    placed: &Placed,
) -> Result<crate::tls::SessionCacheConfig, ConfigError> {
    let [text] = args else {
        return Err(placed.invalid(
            "ssl_session_cache: одна форма off|none|builtin[:N]|shared:name:size (builtin и shared не смешиваются)",
        ));
    };
    match text.as_str() {
        "off" => return Ok(crate::tls::SessionCacheConfig::Off),
        "none" => return Ok(crate::tls::SessionCacheConfig::None),
        "builtin" => return Ok(crate::tls::SessionCacheConfig::Builtin(20480)),
        _ => {}
    }
    if let Some(rest) = text.strip_prefix("builtin:") {
        let max: u64 = rest.parse().map_err(|_| {
            placed.invalid(format!(
                "ssl_session_cache: builtin:N — N положительное число ({text})"
            ))
        })?;
        if max == 0 {
            return Err(placed.invalid("ssl_session_cache: builtin:N должен быть > 0"));
        }
        let max = usize::try_from(max)
            .map_err(|_| placed.invalid("ssl_session_cache: builtin:N слишком велико"))?;
        return Ok(crate::tls::SessionCacheConfig::Builtin(max));
    }
    if let Some(rest) = text.strip_prefix("shared:") {
        let Some((name, size)) = rest.rsplit_once(':') else {
            return Err(placed.invalid("ssl_session_cache: форма shared:name:size"));
        };
        if name.is_empty()
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err(placed.invalid("ssl_session_cache: имя зоны — [A-Za-z0-9_.-]+"));
        }
        let bytes = parse_size(size).map_err(|_| {
            placed.invalid(format!(
                "ssl_session_cache: shared:name:size — не размер ({size})"
            ))
        })?;
        if bytes == 0 {
            return Err(placed.invalid("ssl_session_cache: shared:name:size должен быть > 0"));
        }
        let bytes = usize::try_from(bytes)
            .map_err(|_| placed.invalid("ssl_session_cache: shared:name:size слишком велик"))?;
        return Ok(crate::tls::SessionCacheConfig::Shared {
            name: name.to_string(),
            bytes,
        });
    }
    Err(placed.invalid(format!(
        "ssl_session_cache: неизвестная форма {text}; допустимо off|none|builtin[:N]|shared:name:size"
    )))
}

fn parse_session_timeout(args: &[String], placed: &Placed) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value = parse_time(&text)
        .map_err(|_| placed.invalid(format!("ssl_session_timeout: не время ({text})")))?;
    if value < Duration::from_secs(1) || value > Duration::from_secs(30 * 24 * 3600) {
        return Err(placed.invalid(
            "ssl_session_timeout должен быть от 1s до 30d (отдельный диапазон, без 600-секундного предела)",
        ));
    }
    Ok(value)
}

fn is_ssl_directive(name: &str) -> bool {
    matches!(
        name,
        "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols"
            | "ssl_client_certificate"
            | "ssl_trusted_certificate"
            | "ssl_verify_client"
            | "ssl_crl"
            | "ssl_ciphers"
            | "ssl_prefer_server_ciphers"
            | "ssl_ecdh_curve"
            | "ssl_session_cache"
            | "ssl_session_timeout"
            | "ssl_session_tickets"
            | "ssl_session_ticket_key"
            | "ssl_dhparam"
            | "ssl_verify_depth"
            | "ssl_stapling"
            | "ssl_stapling_file"
            | "ssl_stapling_verify"
            | "ssl_stapling_responder"
            | "ssl_ocsp"
            | "ssl_ocsp_cache"
            | "ssl_ocsp_responder"
            | "ssl_conf_command"
            | "ssl_password_file"
    )
}

/// Файл имеет приоритет над сетью. Сеть включается только при `ssl_stapling on`.
/// При `ssl_stapling_verify on` непроверенный staple не устанавливается.
/// `ssl_stapling_responder` подменяет AIA, если файла нет.
fn http_stapling(ssl: &SslDraft, cert: &Path) -> Option<Vec<u8>> {
    crate::tls::resolve_staple(
        cert,
        ssl.stapling.as_deref(),
        ssl.stapling_enabled.unwrap_or(false),
        ssl.stapling_verify.unwrap_or(false),
        ssl.stapling_responder.as_deref(),
    )
}

/// Сетевое обновление только при `ssl_stapling on` и без `ssl_stapling_file`.
fn network_staple_refresh(
    ssl: &SslDraft,
    cert: &Path,
    names: &[String],
    default: bool,
) -> Option<crate::tls::NetworkStaple> {
    if ssl.stapling.is_some() || !ssl.stapling_enabled.unwrap_or(false) {
        return None;
    }
    Some(crate::tls::NetworkStaple {
        cert: cert.to_path_buf(),
        names: names.to_vec(),
        default,
        verify: ssl.stapling_verify.unwrap_or(false),
        responder: ssl.stapling_responder.clone(),
    })
}

fn set_ssl_once<T>(
    slot: &mut Option<T>,
    value: T,
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    *slot = Some(value);
    Ok(())
}

fn apply_ssl(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    draft: &mut SslDraft,
) -> Result<(), ConfigError> {
    match name {
        "ssl_session_ticket_key" => {
            return Err(placed.invalid(
                "ssl_session_ticket_key не поддерживается: ring Ticketer не принимает внешний ключ, общий ключ между процессами/перезапусками недостижим",
            ));
        }
        "ssl_dhparam" => {
            return Err(placed
                .invalid("ssl_dhparam не поддерживается: DHE/DH-параметров нет в ring provider"));
        }
        "ssl_verify_depth" => {
            return Err(placed.invalid(
                "ssl_verify_depth не поддерживается: webpki не даёт числового ограничения глубины цепочки",
            ));
        }
        "ssl_conf_command" | "ssl_password_file" => {
            return Err(placed.invalid(format!("{name} не поддерживается")));
        }
        _ => {}
    }
    match name {
        "ssl_stapling" => {
            let on = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.stapling_enabled, on, placed, name)
        }
        "ssl_stapling_verify" => {
            let on = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.stapling_verify, on, placed, name)
        }
        "ssl_stapling_responder" => {
            let text = one_string(args, placed)?;
            if !crate::tls::ocsp_responder_url_ok(&text) {
                return Err(placed.invalid("ssl_stapling_responder"));
            }
            set_ssl_once(&mut draft.stapling_responder, text, placed, name)
        }
        "ssl_ocsp" => {
            let text = one_string(args, placed)?;
            let value = match text.as_str() {
                "on" => crate::tls::ClientOcsp::On,
                "off" => crate::tls::ClientOcsp::Off,
                "leaf" => crate::tls::ClientOcsp::Leaf,
                _ => return Err(placed.invalid("ssl_ocsp")),
            };
            set_ssl_once(&mut draft.ocsp, value, placed, name)
        }
        "ssl_ocsp_responder" => {
            let text = one_string(args, placed)?;
            if !crate::tls::ocsp_responder_url_ok(&text) {
                return Err(placed.invalid("ssl_ocsp_responder"));
            }
            set_ssl_once(&mut draft.ocsp_responder, text, placed, name)
        }
        "ssl_ocsp_cache" => {
            let value = parse_ocsp_cache(args, placed)?;
            set_ssl_once(&mut draft.ocsp_cache, value, placed, name)
        }
        "ssl_stapling_file" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            let bytes =
                std::fs::read(&path).map_err(|_| placed.invalid("ssl_stapling_file: файл"))?;
            if bytes.is_empty() || bytes.len() > 65536 {
                return Err(placed.invalid("ssl_stapling_file: файл"));
            }
            set_ssl_once(&mut draft.stapling, bytes, placed, name)
        }
        "ssl_certificate" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.certificate, path, placed, name)
        }
        "ssl_certificate_key" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.key, path, placed, name)
        }
        "ssl_protocols" => {
            let value = parse_protocols(args, placed)?;
            set_ssl_once(&mut draft.protocols, value, placed, name)
        }
        "ssl_client_certificate" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.client_ca, path, placed, name)
        }
        "ssl_trusted_certificate" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.trusted_ca, path, placed, name)
        }
        "ssl_verify_client" => {
            let text = one_string(args, placed)?;
            let value = match text.as_str() {
                "on" => crate::tls::ClientVerify::On,
                "off" => crate::tls::ClientVerify::Off,
                "optional" => crate::tls::ClientVerify::Optional,
                "optional_no_ca" => {
                    return Err(placed.invalid(
                        "ssl_verify_client optional_no_ca не поддерживается: нужен отдельный verifier недоверенной цепочки и канал $ssl_client_* в приложение",
                    ));
                }
                _ => return Err(placed.invalid("ssl_verify_client")),
            };
            set_ssl_once(&mut draft.verify_client, value, placed, name)
        }
        "ssl_crl" => {
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            let path = config_file(base, &text, placed, name)?;
            set_ssl_once(&mut draft.crl, path, placed, name)
        }
        "ssl_ciphers" => {
            let value = parse_ssl_ciphers(args, placed)?;
            set_ssl_once(&mut draft.ciphers, value, placed, name)
        }
        "ssl_prefer_server_ciphers" => {
            let value = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.prefer_server_ciphers, value, placed, name)
        }
        "ssl_ecdh_curve" => {
            let value = parse_ecdh_curve(args, placed)?;
            set_ssl_once(&mut draft.curves, value, placed, name)
        }
        "ssl_session_cache" => {
            let value = parse_session_cache(args, placed)?;
            set_ssl_once(&mut draft.sessions.cache, value, placed, name)
        }
        "ssl_session_timeout" => {
            let value = parse_session_timeout(args, placed)?;
            set_ssl_once(&mut draft.sessions.timeout, value, placed, name)
        }
        "ssl_session_tickets" => {
            let value = on_off(args, placed, name)?;
            set_ssl_once(&mut draft.sessions.tickets, value, placed, name)
        }
        _ => Err(placed.invalid(format!("ssl-директива {name} не поддерживается"))),
    }
}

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

fn parse_socket(text: &str) -> Result<SocketAddr, ConfigError> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Ok(port) = text.parse::<u16>() {
        return Ok(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)));
    }
    if let Some(port) = text
        .strip_prefix("*:")
        .or_else(|| text.strip_prefix("localhost:"))
    {
        let port: u16 = port
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("listen: не адрес сокета ({text})")))?;
        let ip = if text.starts_with("localhost:") {
            Ipv4Addr::LOCALHOST
        } else {
            Ipv4Addr::UNSPECIFIED
        };
        return Ok(SocketAddr::from((ip, port)));
    }
    Err(ConfigError::Invalid(format!(
        "listen: не адрес сокета ({text})"
    )))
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

fn one_string(args: &[String], placed: &Placed) -> Result<String, ConfigError> {
    match args {
        [value] => Ok(value.clone()),
        _ => Err(placed.invalid("нужен один аргумент")),
    }
}

fn one_u32(args: &[String], placed: &Placed) -> Result<u32, ConfigError> {
    let text = one_string(args, placed)?;
    parse_u32(&text).map_err(|_| placed.invalid(format!("не число ({text})")))
}

fn one_size(args: &[String], placed: &Placed) -> Result<u64, ConfigError> {
    let text = one_string(args, placed)?;
    if text == "off" {
        return Err(placed.invalid("размер без лимита не принимается"));
    }
    parse_size(&text).map_err(|_| placed.invalid(format!("не размер ({text})")))
}

fn one_time(args: &[String], placed: &Placed) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    parse_time(&text).map_err(|_| placed.invalid(format!("не время ({text})")))
}

fn parse_u32(text: &str) -> Result<u32, ()> {
    text.parse().map_err(|_| ())
}

fn parse_size(text: &str) -> Result<u64, ()> {
    let (number, factor) = if let Some(number) = text.strip_suffix(['k', 'K']) {
        (number, 1024u64)
    } else if let Some(number) = text.strip_suffix(['m', 'M']) {
        (number, 1024 * 1024)
    } else if let Some(number) = text.strip_suffix(['g', 'G']) {
        (number, 1024 * 1024 * 1024)
    } else {
        (text, 1)
    };
    let number: u64 = number.parse().map_err(|_| ())?;
    number.checked_mul(factor).ok_or(())
}

fn parse_time(text: &str) -> Result<Duration, ()> {
    let (number, unit) = if let Some(number) = text.strip_suffix("ms") {
        (number, "ms")
    } else if let Some(number) = text.strip_suffix(['s', 'm', 'h', 'd', 'w', 'M', 'y']) {
        (number, &text[number.len()..])
    } else {
        (text, "")
    };
    let number: u64 = number.parse().map_err(|_| ())?;
    let seconds = match unit {
        "" | "s" => number,
        "ms" => return Ok(Duration::from_millis(number)),
        "m" => number.checked_mul(60).ok_or(())?,
        "h" => number.checked_mul(3600).ok_or(())?,
        "d" => number.checked_mul(86_400).ok_or(())?,
        "w" => number.checked_mul(86_400 * 7).ok_or(())?,
        "M" => number.checked_mul(86_400 * 30).ok_or(())?,
        "y" => number.checked_mul(86_400 * 365).ok_or(())?,
        _ => return Err(()),
    };
    Ok(Duration::from_secs(seconds))
}

fn place_of(stmt: &Stmt) -> Placed {
    match stmt {
        Stmt::Dir { file, line, .. } | Stmt::Block { file, line, .. } => Placed {
            file: file.clone(),
            line: *line,
        },
    }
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

#[derive(Clone)]
struct ProxyDraft {
    headers: Vec<SetHeader>,
    headers_local: bool,
    hide: Vec<String>,
    /// `proxy_hide_header` текущего уровня (первый на уровне заменяет
    /// унаследованный список, как `ngx_conf_set_str_array_slot`).
    hide_local: bool,
    /// `proxy_pass_header` текущего уровня: снимает дефолтный запрет nginx.
    pass_headers: Vec<String>,
    pass_headers_local: bool,
    /// `proxy_method` и `proxy_set_body` (значение владеет своим уровнем).
    method: Option<crate::proxy::ProxyMethod>,
    method_local: bool,
    set_body: Option<crate::proxy::ProxyBody>,
    set_body_local: bool,
    /// `proxy_pass_request_headers` / `proxy_pass_request_body`.
    pass_request_headers: Option<bool>,
    pass_request_headers_local: bool,
    pass_request_body: Option<bool>,
    pass_request_body_local: bool,
    pass_trailers: Option<bool>,
    pass_trailers_local: bool,
    /// `proxy_ignore_headers`: битовая маска; на уровне накапливается, первый
    /// `proxy_ignore_headers` уровня заменяет унаследованную маску.
    ignore_headers: u32,
    ignore_headers_local: bool,
    /// `proxy_redirect` текущего уровня. `None` — директива не задана
    /// (наследуется), `Some(vec![])` — явный `off`. Первое правило на уровне
    /// заменяет унаследованный набор целиком, как в nginx.
    redirects: Option<Vec<crate::proxy::ProxyRedirect>>,
    redirects_local: bool,
    /// `proxy_cookie_domain`: `None` — наследовать, `Some(vec![])` — `off`.
    cookie_domains: Option<Vec<crate::proxy::RewriteRule>>,
    cookie_domains_local: bool,
    /// `proxy_cookie_path`: `None` — наследовать, `Some(vec![])` — `off`.
    cookie_paths: Option<Vec<crate::proxy::RewriteRule>>,
    cookie_paths_local: bool,
    /// `proxy_cookie_flags`: `None` — наследовать, `Some(vec![])` — `off`.
    cookie_flags: Option<Vec<crate::proxy::CookieFlagsRule>>,
    cookie_flags_local: bool,
    connect: Option<Duration>,
    read: Option<Duration>,
    send: Option<Duration>,
    http_11: Option<bool>,
    next_error: bool,
    next_timeout: bool,
    next_invalid_header: bool,
    next_non_idempotent: bool,
    next_status: Vec<u16>,
    /// `proxy_intercept_errors`, `proxy_ignore_client_abort`,
    /// `proxy_force_ranges`: флаги с наследованием и запретом повтора на
    /// одном уровне (nginx `ngx_conf_set_flag_slot`).
    intercept_errors: Option<bool>,
    intercept_errors_local: bool,
    ignore_client_abort: Option<bool>,
    ignore_client_abort_local: bool,
    force_ranges: Option<bool>,
    force_ranges_local: bool,
    /// `proxy_bind`: `None` — директива не задана (наследуется),
    /// `Some(None)` — явный `off` (локальный адрес выбирает ОС),
    /// `Some(Some(bind))` — литерал или шаблон локального адреса для новых
    /// соединений с апстримом.
    bind: Option<Option<crate::proxy::ProxyBindSpec>>,
    bind_local: bool,
    bind_transparent: bool,
    /// `proxy_socket_keepalive` (по умолчанию off).
    socket_keepalive: Option<bool>,
    socket_keepalive_local: bool,
    /// `proxy_next_upstream_timeout` (0 — без ограничения), `_tries`
    /// (0 — без ограничения), `proxy_limit_rate` (байт/с, 0 — off).
    next_upstream_timeout: Option<Duration>,
    next_upstream_timeout_local: bool,
    next_upstream_tries: Option<u32>,
    next_upstream_tries_local: bool,
    limit_rate: Option<u64>,
    limit_rate_local: bool,
    cache_zone: Option<String>,
    cache_off: bool,
    cache_key: Option<vars::Template>,
    cache_valid: Vec<CacheTime>,
    cache_valid_set: bool,
    valid_here: bool,
    cache_methods: Option<Vec<String>>,
    methods_here: bool,
    /// `proxy_cache_bypass`: условия отказа от чтения из кэша. `None` в
    /// родителе + пустой Vec у ребёнка означают «наследовать»; `*_here`
    /// отличает отсутствие директив на уровне от явного пустого набора
    /// (пустой набор директивой получить нельзя).
    cache_bypass: Vec<vars::Template>,
    bypass_here: bool,
    /// `proxy_no_cache`: условия отказа от сохранения ответа в кэш.
    cache_no_cache: Vec<vars::Template>,
    no_cache_here: bool,
    cache_min_uses: Option<u64>,
    min_uses_here: bool,
    cache_convert_head: Option<bool>,
    convert_head_here: bool,
    cache_lock: Option<bool>,
    lock_here: bool,
    cache_lock_timeout: Option<Duration>,
    lock_timeout_here: bool,
    cache_lock_age: Option<Duration>,
    lock_age_here: bool,
    /// `proxy_cache_max_range_offset` (None — не задана, без ограничения).
    cache_max_range_offset: Option<u64>,
    max_range_offset_here: bool,
    stale_error: bool,
    stale_timeout: bool,
    stale_invalid_header: bool,
    stale_updating: bool,
    stale_http_500: bool,
    stale_http_502: bool,
    stale_http_503: bool,
    stale_http_504: bool,
    stale_http_403: bool,
    stale_http_404: bool,
    stale_http_429: bool,
    stale_here: bool,
    /// `proxy_cache_use_stale off` на текущем уровне: как в nginx, `off`
    /// в списке стирает весь набор на этом уровне и не даёт последующим
    /// директивам того же уровня снова его включить.
    stale_off_here: bool,
    cache_revalidate: Option<bool>,
    revalidate_here: bool,
    cache_background_update: Option<bool>,
    background_update_here: bool,
    mirror: Option<String>,
    mirror_body: Option<bool>,
    /// `proxy_buffering` (по умолчанию on) и `proxy_request_buffering` (on).
    buffering: Option<bool>,
    request_buffering: Option<bool>,
    /// `proxy_buffer_size`, `proxy_buffers number size`,
    /// `proxy_busy_buffers_size`, `proxy_max_temp_file_size`,
    /// `proxy_temp_file_write_size`, `proxy_temp_path`.
    buffer_size: Option<usize>,
    buffers_count: Option<usize>,
    buffers_size: Option<usize>,
    busy_buffers_size: Option<usize>,
    max_temp_file_size: Option<u64>,
    temp_file_write_size: Option<usize>,
    temp_path: Option<(PathBuf, Vec<usize>)>,
    /// Директивы буферизации, уже заданные на текущем уровне (duplicate).
    buffer_seen: Vec<String>,
    ssl_server_name: Option<bool>,
    ssl_name: Option<String>,
    ssl_verify: Option<bool>,
    ssl_trusted_certificate: Option<PathBuf>,
    ssl_protocols: Option<(bool, bool)>,
    ssl_certificate: Option<PathBuf>,
    ssl_certificate_key: Option<PathBuf>,
    ssl_session_reuse: Option<bool>,
    /// Директивы proxy_ssl_*, уже заданные на этом уровне (nginx-подобный
    /// duplicate error). Сбрасывается при входе в дочерний контекст.
    ssl_seen: Vec<String>,
    /// Effective nginx `resolver` settings (inherited unless overridden at
    /// this level) and the committed async resolver instance. The instance is
    /// rebuilt at the end of a context when `resolver_here` or
    /// `resolver_timeout_here` is set; otherwise the parent's instance is
    /// inherited (and its cache stays shared).
    resolver_spec: Option<ResolverSpec>,
    resolver_timeout: Duration,
    resolver_here: bool,
    resolver_timeout_here: bool,
    resolver: Option<Arc<crate::dns::Resolver>>,
}

#[derive(Clone)]
struct ResolverSpec {
    nameservers: Vec<SocketAddr>,
    ipv6: bool,
    ipv4: bool,
    valid: Option<Duration>,
}

struct ParsedPass {
    target: PassTarget,
    uri: Option<String>,
    tls: bool,
    /// Аргумент `proxy_pass` как написан (http://host[:port][/uri]) — из него
    /// строится шаблон `proxy_redirect default`, как `plcf->url` в nginx.
    raw: String,
    /// Логическое имя цели без порта для TLS-проверки/SNI (хост из
    /// proxy_pass или имя upstream-группы), а не выбранный SocketAddr.
    tls_host: String,
    /// Значение `$proxy_host`/Host по умолчанию: логический authority.
    host_label: String,
}

enum PassTarget {
    Addr(SocketAddr),
    Name(String),
    Host { host: String, port: u16 },
}

fn fresh_draft() -> ProxyDraft {
    ProxyDraft {
        headers: Vec::new(),
        headers_local: false,
        hide: Vec::new(),
        hide_local: false,
        pass_headers: Vec::new(),
        pass_headers_local: false,
        method: None,
        method_local: false,
        set_body: None,
        set_body_local: false,
        pass_request_headers: None,
        pass_request_headers_local: false,
        pass_request_body: None,
        pass_request_body_local: false,
        pass_trailers: None,
        pass_trailers_local: false,
        ignore_headers: 0,
        ignore_headers_local: false,
        redirects: None,
        redirects_local: false,
        cookie_domains: None,
        cookie_domains_local: false,
        cookie_paths: None,
        cookie_paths_local: false,
        cookie_flags: None,
        cookie_flags_local: false,
        connect: None,
        read: None,
        send: None,
        http_11: None,
        next_error: true,
        next_timeout: true,
        next_invalid_header: false,
        next_non_idempotent: false,
        next_status: Vec::new(),
        intercept_errors: None,
        intercept_errors_local: false,
        ignore_client_abort: None,
        ignore_client_abort_local: false,
        force_ranges: None,
        force_ranges_local: false,
        bind: None,
        bind_local: false,
        bind_transparent: false,
        socket_keepalive: None,
        socket_keepalive_local: false,
        next_upstream_timeout: None,
        next_upstream_timeout_local: false,
        next_upstream_tries: None,
        next_upstream_tries_local: false,
        limit_rate: None,
        limit_rate_local: false,
        cache_zone: None,
        cache_off: false,
        cache_key: None,
        cache_valid: Vec::new(),
        cache_valid_set: false,
        valid_here: false,
        cache_methods: None,
        methods_here: false,
        cache_bypass: Vec::new(),
        bypass_here: false,
        cache_no_cache: Vec::new(),
        no_cache_here: false,
        cache_min_uses: None,
        min_uses_here: false,
        cache_convert_head: None,
        convert_head_here: false,
        cache_lock: None,
        lock_here: false,
        cache_lock_timeout: None,
        lock_timeout_here: false,
        cache_lock_age: None,
        lock_age_here: false,
        cache_max_range_offset: None,
        max_range_offset_here: false,
        stale_error: false,
        stale_timeout: false,
        stale_invalid_header: false,
        stale_updating: false,
        stale_http_500: false,
        stale_http_502: false,
        stale_http_503: false,
        stale_http_504: false,
        stale_http_403: false,
        stale_http_404: false,
        stale_http_429: false,
        stale_here: false,
        stale_off_here: false,
        cache_revalidate: None,
        revalidate_here: false,
        cache_background_update: None,
        background_update_here: false,
        mirror: None,
        mirror_body: None,
        buffering: None,
        request_buffering: None,
        buffer_size: None,
        buffers_count: None,
        buffers_size: None,
        busy_buffers_size: None,
        max_temp_file_size: None,
        temp_file_write_size: None,
        temp_path: None,
        buffer_seen: Vec::new(),
        ssl_server_name: None,
        ssl_name: None,
        ssl_verify: None,
        ssl_trusted_certificate: None,
        ssl_protocols: None,
        ssl_certificate: None,
        ssl_certificate_key: None,
        ssl_session_reuse: None,
        ssl_seen: Vec::new(),
        resolver_spec: None,
        resolver_timeout: Duration::from_secs(30),
        resolver_here: false,
        resolver_timeout_here: false,
        resolver: None,
    }
}

fn child_draft(parent: &ProxyDraft) -> ProxyDraft {
    let mut draft = parent.clone();
    draft.headers_local = false;
    draft.hide_local = false;
    draft.pass_headers_local = false;
    draft.method_local = false;
    draft.set_body_local = false;
    draft.pass_request_headers_local = false;
    draft.pass_request_body_local = false;
    draft.pass_trailers_local = false;
    draft.ignore_headers_local = false;
    draft.intercept_errors_local = false;
    draft.ignore_client_abort_local = false;
    draft.force_ranges_local = false;
    draft.bind_local = false;
    draft.socket_keepalive_local = false;
    draft.next_upstream_timeout_local = false;
    draft.next_upstream_tries_local = false;
    draft.limit_rate_local = false;
    draft.valid_here = false;
    draft.methods_here = false;
    draft.bypass_here = false;
    draft.no_cache_here = false;
    draft.min_uses_here = false;
    draft.convert_head_here = false;
    draft.lock_here = false;
    draft.lock_timeout_here = false;
    draft.lock_age_here = false;
    draft.max_range_offset_here = false;
    draft.stale_here = false;
    draft.stale_off_here = false;
    draft.revalidate_here = false;
    draft.background_update_here = false;
    draft.redirects_local = false;
    draft.cookie_domains_local = false;
    draft.cookie_paths_local = false;
    draft.cookie_flags_local = false;
    draft.buffer_seen.clear();
    draft.ssl_seen.clear();
    draft.resolver_here = false;
    draft.resolver_timeout_here = false;
    draft
}

impl ProxyDraft {
    /// Build the async resolver for this context when `resolver` or
    /// `resolver_timeout` was set here. Without a local override the inherited
    /// instance (shared cache) is kept.
    fn commit_resolver(&mut self) {
        if !(self.resolver_here || self.resolver_timeout_here) {
            return;
        }
        self.resolver = self.resolver_spec.as_ref().map(|spec| {
            Arc::new(crate::dns::Resolver::new(crate::dns::ResolverConfig {
                nameservers: spec.nameservers.clone(),
                timeout: self.resolver_timeout,
                ipv6: spec.ipv6,
                ipv4: spec.ipv4,
                valid: spec.valid,
                cache_capacity: crate::dns::ResolverConfig::DEFAULT_CACHE_CAPACITY,
            }))
        });
    }
}

fn is_proxy_directive(name: &str) -> bool {
    matches!(
        name,
        "proxy_set_header"
            | "proxy_hide_header"
            | "proxy_pass_header"
            | "proxy_ignore_headers"
            | "proxy_method"
            | "proxy_set_body"
            | "proxy_pass_request_headers"
            | "proxy_pass_request_body"
            | "proxy_pass_trailers"
            | "proxy_redirect"
            | "proxy_cookie_domain"
            | "proxy_cookie_path"
            | "proxy_cookie_flags"
            | "proxy_connect_timeout"
            | "proxy_read_timeout"
            | "proxy_send_timeout"
            | "proxy_http_version"
            | "proxy_next_upstream"
            | "proxy_next_upstream_timeout"
            | "proxy_next_upstream_tries"
            | "proxy_intercept_errors"
            | "proxy_ignore_client_abort"
            | "proxy_limit_rate"
            | "proxy_force_ranges"
            | "proxy_bind"
            | "proxy_socket_keepalive"
            | "proxy_cache"
            | "proxy_cache_valid"
            | "proxy_cache_key"
            | "proxy_cache_methods"
            | "proxy_cache_use_stale"
            | "proxy_cache_lock"
            | "proxy_cache_lock_timeout"
            | "proxy_cache_lock_age"
            | "proxy_cache_background_update"
            | "proxy_cache_revalidate"
            | "proxy_cache_bypass"
            | "proxy_no_cache"
            | "proxy_cache_min_uses"
            | "proxy_cache_purge"
            | "proxy_cache_convert_head"
            | "proxy_cache_max_range_offset"
            | "proxy_store"
            | "proxy_store_access"
            | "mirror"
            | "mirror_request_body"
            | "proxy_ssl_server_name"
            | "proxy_ssl_name"
            | "proxy_ssl_verify"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify_depth"
            | "proxy_ssl_protocols"
            | "proxy_ssl_certificate"
            | "proxy_ssl_certificate_key"
            | "proxy_ssl_session_reuse"
            | "proxy_ssl_ciphers"
            | "proxy_ssl_crl"
            | "proxy_ssl_password_file"
            | "proxy_ssl_conf_command"
            | "proxy_ssl_certificate_cache"
            | "proxy_ssl_key_log"
            | "proxy_buffering"
            | "proxy_request_buffering"
            | "proxy_buffer_size"
            | "proxy_buffers"
            | "proxy_busy_buffers_size"
            | "proxy_max_temp_file_size"
            | "proxy_temp_file_write_size"
            | "proxy_temp_path"
            | "resolver"
            | "resolver_timeout"
    )
}

fn apply_proxy(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
    known: &HashSet<String>,
    base: &Path,
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    match name {
        "proxy_set_header" => {
            if args.len() != 2 {
                return Err(placed.invalid("proxy_set_header: имя и значение"));
            }
            if !header_token(&args[0]) {
                return Err(placed.invalid("proxy_set_header: имя"));
            }
            let text = &args[1];
            if text
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(placed.invalid("proxy_set_header: перевод строки в значении"));
            }
            let (value, template) = match header_val(name, text, placed) {
                Ok(value) => (value, None),
                Err(legacy) => {
                    // Переменные сверх legacy-набора (`$host`, `$remote_addr`,
                    // `$http_*`, `$proxy_add_x_forwarded_for`) — полноценный
                    // шаблон, в том числе с `auth_request_set`-переменными.
                    if !text.contains('$') {
                        return Err(legacy);
                    }
                    let template = vars::parse_template(text, false, known).map_err(|message| {
                        placed.invalid(format!("proxy_set_header: {message}"))
                    })?;
                    (HeaderVal::Literal(String::new()), Some(template))
                }
            };
            if !draft.headers_local {
                draft.headers.clear();
                draft.headers_local = true;
            }
            draft.headers.push(SetHeader {
                name: args[0].clone(),
                value,
                template,
            });
        }
        "proxy_hide_header" => {
            let name = one_string(args, placed)?;
            if !header_token(&name) {
                return Err(placed.invalid("proxy_hide_header: имя"));
            }
            if !draft.hide_local {
                draft.hide.clear();
                draft.hide_local = true;
            }
            draft.hide.push(name.to_ascii_lowercase());
        }
        "proxy_pass_header" => {
            let name = one_string(args, placed)?;
            if !header_token(&name) {
                return Err(placed.invalid("proxy_pass_header: имя"));
            }
            if !draft.pass_headers_local {
                draft.pass_headers.clear();
                draft.pass_headers_local = true;
            }
            draft.pass_headers.push(name.to_ascii_lowercase());
        }
        "proxy_ignore_headers" => {
            if args.is_empty() {
                return Err(placed.invalid("proxy_ignore_headers: field ..."));
            }
            let mut mask = 0u32;
            for arg in args {
                let Some(bit) = crate::proxy::ignore_header_bit(arg) else {
                    return Err(placed.invalid(format!("proxy_ignore_headers: {arg}")));
                };
                mask |= bit;
            }
            if !draft.ignore_headers_local {
                draft.ignore_headers = 0;
                draft.ignore_headers_local = true;
            }
            draft.ignore_headers |= mask;
        }
        "proxy_method" => {
            if args.len() != 1 {
                return Err(placed.invalid("proxy_method: method"));
            }
            if draft.method_local {
                return Err(placed.invalid("proxy_method: директива уже задана"));
            }
            draft.method = Some(parse_proxy_method(&args[0], placed, known)?);
            draft.method_local = true;
        }
        "proxy_set_body" => {
            if args.len() != 1 {
                return Err(placed.invalid("proxy_set_body: value"));
            }
            if draft.set_body_local {
                return Err(placed.invalid("proxy_set_body: директива уже задана"));
            }
            let template = vars::parse_template(&args[0], false, known)
                .map_err(|message| placed.invalid(format!("proxy_set_body: {message}")))?;
            draft.set_body = Some(match template.as_static() {
                Some(text) => {
                    crate::proxy::ProxyBody::Literal(bytes::Bytes::copy_from_slice(text.as_bytes()))
                }
                None => crate::proxy::ProxyBody::Template(template),
            });
            draft.set_body_local = true;
        }
        "proxy_pass_request_headers" => {
            if draft.pass_request_headers_local {
                return Err(placed.invalid("proxy_pass_request_headers: директива уже задана"));
            }
            draft.pass_request_headers = Some(on_off(args, placed, name)?);
            draft.pass_request_headers_local = true;
        }
        "proxy_pass_request_body" => {
            if draft.pass_request_body_local {
                return Err(placed.invalid("proxy_pass_request_body: директива уже задана"));
            }
            draft.pass_request_body = Some(on_off(args, placed, name)?);
            draft.pass_request_body_local = true;
        }
        "proxy_redirect" => {
            if args.is_empty() || args.len() > 2 {
                return Err(placed.invalid("proxy_redirect: off | default | redirect replacement"));
            }
            if args.len() == 1 {
                if args[0] == "off" {
                    if draft.redirects_local {
                        return Err(placed
                            .invalid("proxy_redirect: off нельзя сочетать с другими правилами"));
                    }
                    draft.redirects = Some(Vec::new());
                    draft.redirects_local = true;
                    return Ok(());
                }
                if args[0] != "default" {
                    return Err(placed.invalid(format!(
                        "proxy_redirect: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.redirects_local && draft.redirects.as_ref().is_some_and(Vec::is_empty) {
                    return Err(
                        placed.invalid("proxy_redirect: off нельзя сочетать с другими правилами")
                    );
                }
                if !draft.redirects_local {
                    draft.redirects = Some(Vec::new());
                    draft.redirects_local = true;
                }
                draft
                    .redirects
                    .get_or_insert_with(Vec::new)
                    .push(crate::proxy::ProxyRedirect::Default);
                return Ok(());
            }
            let rule = parse_redirect_rule(&args[0], &args[1], placed, known)?;
            if draft.redirects_local && draft.redirects.as_ref().is_some_and(Vec::is_empty) {
                return Err(
                    placed.invalid("proxy_redirect: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.redirects_local {
                draft.redirects = Some(Vec::new());
                draft.redirects_local = true;
            }
            draft
                .redirects
                .get_or_insert_with(Vec::new)
                .push(crate::proxy::ProxyRedirect::Rule(rule));
        }
        "proxy_cookie_domain" => {
            if args.is_empty() || args.len() > 2 {
                return Err(placed.invalid("proxy_cookie_domain: off | domain replacement"));
            }
            if args.len() == 1 {
                if args[0] != "off" {
                    return Err(placed.invalid(format!(
                        "proxy_cookie_domain: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.cookie_domains_local {
                    return Err(placed
                        .invalid("proxy_cookie_domain: off нельзя сочетать с другими правилами"));
                }
                draft.cookie_domains = Some(Vec::new());
                draft.cookie_domains_local = true;
                return Ok(());
            }
            let rule = parse_cookie_domain_rule(&args[0], &args[1], placed, known)?;
            if draft.cookie_domains_local
                && draft.cookie_domains.as_ref().is_some_and(Vec::is_empty)
            {
                return Err(
                    placed.invalid("proxy_cookie_domain: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.cookie_domains_local {
                draft.cookie_domains = Some(Vec::new());
                draft.cookie_domains_local = true;
            }
            draft.cookie_domains.get_or_insert_with(Vec::new).push(rule);
        }
        "proxy_cookie_path" => {
            if args.is_empty() || args.len() > 2 {
                return Err(placed.invalid("proxy_cookie_path: off | path replacement"));
            }
            if args.len() == 1 {
                if args[0] != "off" {
                    return Err(placed.invalid(format!(
                        "proxy_cookie_path: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.cookie_paths_local {
                    return Err(placed
                        .invalid("proxy_cookie_path: off нельзя сочетать с другими правилами"));
                }
                draft.cookie_paths = Some(Vec::new());
                draft.cookie_paths_local = true;
                return Ok(());
            }
            let rule = parse_cookie_path_rule(&args[0], &args[1], placed, known)?;
            if draft.cookie_paths_local && draft.cookie_paths.as_ref().is_some_and(Vec::is_empty) {
                return Err(
                    placed.invalid("proxy_cookie_path: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.cookie_paths_local {
                draft.cookie_paths = Some(Vec::new());
                draft.cookie_paths_local = true;
            }
            draft.cookie_paths.get_or_insert_with(Vec::new).push(rule);
        }
        "proxy_cookie_flags" => {
            if args.is_empty() {
                return Err(placed.invalid("proxy_cookie_flags: cookie и флаги"));
            }
            if args.len() == 1 {
                if args[0] != "off" {
                    return Err(placed.invalid(format!(
                        "proxy_cookie_flags: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.cookie_flags_local {
                    return Err(placed
                        .invalid("proxy_cookie_flags: off нельзя сочетать с другими правилами"));
                }
                draft.cookie_flags = Some(Vec::new());
                draft.cookie_flags_local = true;
                return Ok(());
            }
            let rule = parse_cookie_flags_rule(&args[0], &args[1..], placed, known)?;
            if draft.cookie_flags_local && draft.cookie_flags.as_ref().is_some_and(Vec::is_empty) {
                return Err(
                    placed.invalid("proxy_cookie_flags: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.cookie_flags_local {
                draft.cookie_flags = Some(Vec::new());
                draft.cookie_flags_local = true;
            }
            draft.cookie_flags.get_or_insert_with(Vec::new).push(rule);
        }
        "proxy_connect_timeout" => {
            draft.connect = Some(proxy_time("proxy_connect_timeout", args, placed)?);
        }
        "proxy_read_timeout" => {
            draft.read = Some(proxy_time("proxy_read_timeout", args, placed)?);
        }
        "proxy_send_timeout" => {
            draft.send = Some(proxy_time("proxy_send_timeout", args, placed)?);
        }
        "proxy_pass_trailers" => {
            if draft.pass_trailers_local {
                return Err(placed.invalid("proxy_pass_trailers: директива уже задана"));
            }
            draft.pass_trailers = Some(on_off(args, placed, name)?);
            draft.pass_trailers_local = true;
        }
        "proxy_http_version" => {
            let value = one_string(args, placed)?;
            draft.http_11 = Some(match value.as_str() {
                "1.1" => true,
                "1.0" => false,
                _ => return Err(placed.invalid("proxy_http_version: 1.0 или 1.1")),
            });
        }
        "proxy_buffering" => {
            buffer_once(draft, name, placed)?;
            draft.buffering = Some(on_off(args, placed, name)?);
        }
        "proxy_request_buffering" => {
            buffer_once(draft, name, placed)?;
            draft.request_buffering = Some(on_off(args, placed, name)?);
        }
        "proxy_buffer_size" => {
            buffer_once(draft, name, placed)?;
            let size = proxy_buffer_size(name, args, placed)?;
            draft.buffer_size = Some(size);
        }
        "proxy_buffers" => {
            buffer_once(draft, name, placed)?;
            let [number, size] = args else {
                return Err(placed.invalid("proxy_buffers: число и размер"));
            };
            let number = parse_u32(number).map_err(|_| {
                placed.invalid(format!("proxy_buffers: неверное число буферов ({number})"))
            })?;
            if number == 0 {
                return Err(placed.invalid("proxy_buffers: число буферов 0"));
            }
            let size = parse_size(size)
                .map_err(|_| placed.invalid(format!("proxy_buffers: не размер буфера ({size})")))?;
            if size == 0 {
                return Err(placed.invalid("proxy_buffers: размер буфера 0"));
            }
            let count = usize::try_from(number)
                .map_err(|_| placed.invalid("proxy_buffers: слишком много буферов"))?;
            let size = usize::try_from(size)
                .map_err(|_| placed.invalid("proxy_buffers: слишком большой буфер"))?;
            draft.buffers_count = Some(count);
            draft.buffers_size = Some(size);
        }
        "proxy_busy_buffers_size" => {
            buffer_once(draft, name, placed)?;
            let size = proxy_buffer_size(name, args, placed)?;
            draft.busy_buffers_size = Some(size);
        }
        "proxy_max_temp_file_size" => {
            buffer_once(draft, name, placed)?;
            let [value] = args else {
                return Err(placed.invalid("proxy_max_temp_file_size: один размер"));
            };
            if value == "off" {
                return Err(placed.invalid("proxy_max_temp_file_size: не размер (off)"));
            }
            let size = parse_size(value).map_err(|_| {
                placed.invalid(format!("proxy_max_temp_file_size: не размер ({value})"))
            })?;
            draft.max_temp_file_size = Some(size);
        }
        "proxy_temp_file_write_size" => {
            buffer_once(draft, name, placed)?;
            let size = proxy_buffer_size(name, args, placed)?;
            draft.temp_file_write_size = Some(size);
        }
        "proxy_temp_path" => {
            buffer_once(draft, name, placed)?;
            if args.is_empty() || args.len() > 4 {
                return Err(
                    placed.invalid("proxy_temp_path: путь и до трёх уровней каталогов (1..3)")
                );
            }
            reject_var_path(&args[0], placed, name)?;
            let path = config_file(base, &args[0], placed, name)?;
            let mut levels = Vec::new();
            for level in &args[1..] {
                let value = parse_u32(level).map_err(|_| {
                    placed.invalid(format!("proxy_temp_path: неверный уровень ({level})"))
                })?;
                if !(1..=3).contains(&value) {
                    return Err(
                        placed.invalid(format!("proxy_temp_path: уровень вне 1..3 ({level})"))
                    );
                }
                levels.push(value as usize);
            }
            draft.temp_path = Some((path, levels));
        }
        "proxy_next_upstream_timeout" => {
            if draft.next_upstream_timeout_local {
                return Err(placed.invalid("proxy_next_upstream_timeout: директива уже задана"));
            }
            draft.next_upstream_timeout = Some(one_time(args, placed)?);
            draft.next_upstream_timeout_local = true;
        }
        "proxy_next_upstream_tries" => {
            if draft.next_upstream_tries_local {
                return Err(placed.invalid("proxy_next_upstream_tries: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("proxy_next_upstream_tries: не число ({text})")));
            }
            let value: u32 = text.parse().map_err(|_| {
                placed.invalid(format!("proxy_next_upstream_tries: не число ({text})"))
            })?;
            draft.next_upstream_tries = Some(value);
            draft.next_upstream_tries_local = true;
        }
        "proxy_intercept_errors" => {
            if draft.intercept_errors_local {
                return Err(placed.invalid("proxy_intercept_errors: директива уже задана"));
            }
            draft.intercept_errors = Some(on_off(args, placed, name)?);
            draft.intercept_errors_local = true;
        }
        "proxy_ignore_client_abort" => {
            if draft.ignore_client_abort_local {
                return Err(placed.invalid("proxy_ignore_client_abort: директива уже задана"));
            }
            draft.ignore_client_abort = Some(on_off(args, placed, name)?);
            draft.ignore_client_abort_local = true;
        }
        "proxy_force_ranges" => {
            if draft.force_ranges_local {
                return Err(placed.invalid("proxy_force_ranges: директива уже задана"));
            }
            draft.force_ranges = Some(on_off(args, placed, name)?);
            draft.force_ranges_local = true;
        }
        "proxy_bind" => {
            if draft.bind_local {
                return Err(placed.invalid("proxy_bind: директива уже задана"));
            }
            if args.is_empty() {
                return Err(placed.invalid("proxy_bind: адрес или off"));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid("proxy_bind: off без параметров"));
                }
                draft.bind = Some(None);
                draft.bind_transparent = false;
            } else {
                let transparent = bind_transparent_flag("proxy_bind", args, placed)?;
                draft.bind = Some(Some(parse_proxy_bind(&args[0], placed, known, false)?));
                draft.bind_transparent = transparent;
            }
            draft.bind_local = true;
        }
        "proxy_socket_keepalive" => {
            if draft.socket_keepalive_local {
                return Err(placed.invalid("proxy_socket_keepalive: директива уже задана"));
            }
            draft.socket_keepalive = Some(on_off(args, placed, name)?);
            draft.socket_keepalive_local = true;
        }
        "proxy_limit_rate" => {
            if draft.limit_rate_local {
                return Err(placed.invalid("proxy_limit_rate: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.contains('$') {
                return Err(
                    placed.invalid("proxy_limit_rate: переменные в rate ещё не принимаются")
                );
            }
            let rate = parse_size(&text)
                .map_err(|_| placed.invalid(format!("proxy_limit_rate: не размер ({text})")))?;
            draft.limit_rate = Some(rate);
            draft.limit_rate_local = true;
        }
        "proxy_next_upstream" => {
            if args.is_empty() {
                return Err(placed.invalid("proxy_next_upstream без аргументов"));
            }
            if args.iter().any(|arg| arg == "off") {
                if args.len() != 1 {
                    return Err(placed.invalid("proxy_next_upstream: off отдельно"));
                }
                draft.next_error = false;
                draft.next_timeout = false;
                draft.next_invalid_header = false;
                draft.next_non_idempotent = false;
                draft.next_status.clear();
                return Ok(());
            }
            draft.next_error = false;
            draft.next_timeout = false;
            draft.next_invalid_header = false;
            draft.next_non_idempotent = false;
            draft.next_status.clear();
            for arg in args {
                match arg.as_str() {
                    "error" => draft.next_error = true,
                    "invalid_header" => draft.next_invalid_header = true,
                    "timeout" => draft.next_timeout = true,
                    "non_idempotent" => draft.next_non_idempotent = true,
                    other if other.starts_with("http_") => {
                        let code: u16 = other[5..]
                            .parse()
                            .map_err(|_| placed.invalid(format!("proxy_next_upstream: {other}")))?;
                        if !(300..=599).contains(&code) {
                            return Err(placed.invalid(format!("proxy_next_upstream: {other}")));
                        }
                        draft.next_status.push(code);
                    }
                    _ => return Err(placed.invalid(format!("proxy_next_upstream: {arg}"))),
                }
            }
        }
        "proxy_cache" => {
            let value = one_string(args, placed)?;
            if value == "off" {
                draft.cache_off = true;
                draft.cache_zone = None;
            } else if zone_name(&value) {
                draft.cache_off = false;
                draft.cache_zone = Some(value);
            } else {
                return Err(placed.invalid("proxy_cache: зона или off"));
            }
        }
        "proxy_cache_valid" => parse_cache_valid(args, placed, draft)?,
        "proxy_cache_key" => {
            let text = one_string(args, placed)?;
            draft.cache_key = Some(parse_cache_key(&text, known, placed)?);
        }
        "proxy_cache_methods" => parse_cache_methods(args, placed, draft)?,
        "proxy_cache_bypass" => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_bypass,
            &mut draft.bypass_here,
        )?,
        "proxy_no_cache" => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_no_cache,
            &mut draft.no_cache_here,
        )?,
        "proxy_cache_min_uses" => {
            if draft.min_uses_here {
                return Err(placed.invalid("proxy_cache_min_uses: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid("proxy_cache_min_uses: целое число"));
            }
            let value: u64 = text
                .parse()
                .map_err(|_| placed.invalid("proxy_cache_min_uses: целое число"))?;
            draft.cache_min_uses = Some(value);
            draft.min_uses_here = true;
        }
        "proxy_cache_convert_head" => {
            if draft.convert_head_here {
                return Err(placed.invalid("proxy_cache_convert_head: директива уже задана"));
            }
            draft.cache_convert_head = Some(on_off(args, placed, name)?);
            draft.convert_head_here = true;
        }
        "proxy_cache_use_stale" => parse_cache_stale(args, placed, draft)?,
        "proxy_cache_lock" => {
            if draft.lock_here {
                return Err(placed.invalid("proxy_cache_lock: директива уже задана"));
            }
            draft.cache_lock = Some(on_off(args, placed, name)?);
            draft.lock_here = true;
        }
        "proxy_cache_lock_timeout" => {
            if draft.lock_timeout_here {
                return Err(placed.invalid("proxy_cache_lock_timeout: директива уже задана"));
            }
            draft.cache_lock_timeout = Some(cache_lock_time(name, args, placed)?);
            draft.lock_timeout_here = true;
        }
        "proxy_cache_lock_age" => {
            if draft.lock_age_here {
                return Err(placed.invalid("proxy_cache_lock_age: директива уже задана"));
            }
            draft.cache_lock_age = Some(cache_lock_time(name, args, placed)?);
            draft.lock_age_here = true;
        }
        "proxy_cache_max_range_offset" => {
            if draft.max_range_offset_here {
                return Err(placed.invalid("proxy_cache_max_range_offset: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.contains('$') {
                return Err(
                    placed.invalid("proxy_cache_max_range_offset: переменные ещё не принимаются")
                );
            }
            let offset = parse_size(&text).map_err(|_| {
                placed.invalid(format!("proxy_cache_max_range_offset: не размер ({text})"))
            })?;
            // nginx хранит значение в off_t: больше NGX_MAX_OFF_T_VALUE не принимает.
            if offset > i64::MAX as u64 {
                return Err(placed.invalid(format!(
                    "proxy_cache_max_range_offset: слишком большое значение ({text})"
                )));
            }
            draft.cache_max_range_offset = Some(offset);
            draft.max_range_offset_here = true;
        }
        "proxy_cache_revalidate" => {
            if draft.revalidate_here {
                return Err(placed.invalid("proxy_cache_revalidate: директива уже задана"));
            }
            draft.cache_revalidate = Some(on_off(args, placed, name)?);
            draft.revalidate_here = true;
        }
        "proxy_cache_background_update" => {
            if draft.background_update_here {
                return Err(placed.invalid("proxy_cache_background_update: директива уже задана"));
            }
            draft.cache_background_update = Some(on_off(args, placed, name)?);
            draft.background_update_here = true;
        }
        "mirror" => parse_mirror(args, placed, draft)?,
        "mirror_request_body" => {
            draft.mirror_body = Some(on_off(args, placed, name)?);
        }
        "resolver" => {
            if draft.resolver_here {
                return Err(placed.invalid("resolver: директива уже задана на этом уровне"));
            }
            draft.resolver_spec = if resolver_is_off(args) {
                None
            } else {
                Some(parse_resolver(args, placed)?)
            };
            draft.resolver_here = true;
        }
        "resolver_timeout" => {
            if draft.resolver_timeout_here {
                return Err(placed.invalid("resolver_timeout: директива уже задана на этом уровне"));
            }
            draft.resolver_timeout = parse_resolver_timeout(args, placed)?;
            draft.resolver_timeout_here = true;
        }
        "proxy_cache_purge" | "proxy_store" | "proxy_store_access" => {
            return Err(placed.invalid(format!("{name} ещё не принимается")));
        }
        "proxy_ssl_server_name" => {
            ssl_once(draft, name, placed)?;
            draft.ssl_server_name = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_name" => {
            ssl_once(draft, name, placed)?;
            let value = one_string(args, placed)?;
            if !crate::tls::valid_client_name(&value) {
                return Err(placed.invalid(
                    "proxy_ssl_name: только литеральное DNS-имя или IP без порта, схемы, пути и $",
                ));
            }
            draft.ssl_name = Some(value);
        }
        "proxy_ssl_verify" => {
            ssl_once(draft, name, placed)?;
            let value = on_off(args, placed, name)?;
            draft.ssl_verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "proxy_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "proxy_ssl_trusted_certificate" => {
            ssl_once(draft, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.ssl_trusted_certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_protocols" => {
            ssl_once(draft, name, placed)?;
            draft.ssl_protocols = Some(parse_proxy_protocols(args, placed)?);
        }
        "proxy_ssl_certificate" => {
            ssl_once(draft, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.ssl_certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_certificate_key" => {
            ssl_once(draft, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.ssl_certificate_key = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_session_reuse" => {
            ssl_once(draft, name, placed)?;
            draft.ssl_session_reuse = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_verify_depth"
        | "proxy_ssl_ciphers"
        | "proxy_ssl_crl"
        | "proxy_ssl_password_file"
        | "proxy_ssl_conf_command"
        | "proxy_ssl_certificate_cache"
        | "proxy_ssl_key_log" => {
            return Err(placed.invalid(format!("{name} не поддерживается")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

/// Шаблон значения директив переписывания заголовков: переменные проверяются
/// по известным именам, захваты регулярных выражений (`$1`..`$9`) не
/// поддерживаются и отвергаются как неизвестная переменная.
fn rewrite_template(
    directive: &str,
    raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<vars::Template, ConfigError> {
    if raw
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid(format!("{directive}: перевод строки в значении")));
    }
    vars::parse_template(raw, false, known)
        .map_err(|err| placed.invalid(format!("{directive}: {err}")))
}

fn rewrite_regex(
    directive: &str,
    pattern: &str,
    ignore_case: bool,
    placed: &Placed,
) -> Result<regex::Regex, ConfigError> {
    compile_regex(pattern, ignore_case).map_err(|err| match err {
        ConfigError::Invalid(message) => placed.invalid(format!("{directive}: {message}")),
        other => other,
    })
}

fn parse_redirect_rule(
    pattern_raw: &str,
    replacement_raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::RewriteRule, ConfigError> {
    if pattern_raw.is_empty() {
        return Err(placed.invalid("proxy_redirect: пустой шаблон"));
    }
    let replacement = rewrite_template("proxy_redirect", replacement_raw, placed, known)?;
    if let Some(rest) = pattern_raw.strip_prefix('~') {
        let (ignore_case, body) = match rest.strip_prefix('*') {
            Some(body) => (true, body),
            None => (false, rest),
        };
        let pattern = rewrite_regex("proxy_redirect", body, ignore_case, placed)?;
        Ok(crate::proxy::RewriteRule::Regex {
            pattern,
            replacement,
        })
    } else {
        let pattern = rewrite_template("proxy_redirect", pattern_raw, placed, known)?;
        Ok(crate::proxy::RewriteRule::Text {
            pattern,
            replacement,
        })
    }
}

fn bad_cookie_value_char(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f || byte == b';'
}

fn parse_cookie_domain_rule(
    from_raw: &str,
    to_raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::RewriteRule, ConfigError> {
    if let Some(body) = from_raw.strip_prefix('~') {
        // nginx всегда компилирует regex для Domain без учёта регистра.
        let pattern = rewrite_regex("proxy_cookie_domain", body, true, placed)?;
        let replacement = rewrite_template("proxy_cookie_domain", to_raw, placed, known)?;
        return Ok(crate::proxy::RewriteRule::Regex {
            pattern,
            replacement,
        });
    }
    // Ведущая точка в обеих частях литеральной формы отбрасывается; точка
    // исходного значения при этом сохраняется (ngx_http_proxy_rewrite_domain_handler).
    let from = from_raw.strip_prefix('.').unwrap_or(from_raw);
    let to = to_raw.strip_prefix('.').unwrap_or(to_raw);
    if from.is_empty() {
        return Err(placed.invalid("proxy_cookie_domain: пустой домен"));
    }
    for (what, value) in [("from", from), ("to", to)] {
        if value.bytes().any(|byte| {
            bad_cookie_value_char(byte)
                || byte.is_ascii_whitespace()
                || byte == b'/'
                || byte == b'='
        }) {
            return Err(
                placed.invalid(format!("proxy_cookie_domain: недопустимый символ в {what}"))
            );
        }
    }
    let pattern = rewrite_template("proxy_cookie_domain", from, placed, known)?;
    let replacement = rewrite_template("proxy_cookie_domain", to, placed, known)?;
    Ok(crate::proxy::RewriteRule::Text {
        pattern,
        replacement,
    })
}

fn parse_cookie_path_rule(
    from_raw: &str,
    to_raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::RewriteRule, ConfigError> {
    if let Some(rest) = from_raw.strip_prefix('~') {
        let (ignore_case, body) = match rest.strip_prefix('*') {
            Some(body) => (true, body),
            None => (false, rest),
        };
        let pattern = rewrite_regex("proxy_cookie_path", body, ignore_case, placed)?;
        let replacement = rewrite_template("proxy_cookie_path", to_raw, placed, known)?;
        return Ok(crate::proxy::RewriteRule::Regex {
            pattern,
            replacement,
        });
    }
    if from_raw.is_empty() {
        return Err(placed.invalid("proxy_cookie_path: пустой путь"));
    }
    for (what, value) in [("from", from_raw), ("to", to_raw)] {
        if value.bytes().any(bad_cookie_value_char) {
            return Err(placed.invalid(format!("proxy_cookie_path: недопустимый символ в {what}")));
        }
    }
    let pattern = rewrite_template("proxy_cookie_path", from_raw, placed, known)?;
    let replacement = rewrite_template("proxy_cookie_path", to_raw, placed, known)?;
    Ok(crate::proxy::RewriteRule::Text {
        pattern,
        replacement,
    })
}

fn parse_cookie_flags_rule(
    cookie_raw: &str,
    flags_raw: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::CookieFlagsRule, ConfigError> {
    use crate::proxy::{
        CookieFlagsRule, CookieName, COOKIE_HTTPONLY_OFF, COOKIE_HTTPONLY_ON, COOKIE_SAMESITE_LAX,
        COOKIE_SAMESITE_NONE, COOKIE_SAMESITE_OFF, COOKIE_SAMESITE_STRICT, COOKIE_SECURE_OFF,
        COOKIE_SECURE_ON,
    };
    let cookie = if let Some(body) = cookie_raw.strip_prefix('~') {
        // nginx компилирует regex имени cookie без учёта регистра.
        CookieName::Regex(rewrite_regex("proxy_cookie_flags", body, true, placed)?)
    } else {
        if cookie_raw.is_empty() {
            return Err(placed.invalid("proxy_cookie_flags: пустое имя cookie"));
        }
        CookieName::Name(rewrite_template(
            "proxy_cookie_flags",
            cookie_raw,
            placed,
            known,
        )?)
    };
    let mut flags = 0u32;
    for raw in flags_raw {
        let lower = raw.to_ascii_lowercase();
        let bit = match lower.as_str() {
            "secure" => COOKIE_SECURE_ON,
            "nosecure" => COOKIE_SECURE_OFF,
            "httponly" => COOKIE_HTTPONLY_ON,
            "nohttponly" => COOKIE_HTTPONLY_OFF,
            "samesite=strict" => COOKIE_SAMESITE_STRICT,
            "samesite=lax" => COOKIE_SAMESITE_LAX,
            "samesite=none" => COOKIE_SAMESITE_NONE,
            "nosamesite" => COOKIE_SAMESITE_OFF,
            _ => {
                return Err(placed.invalid(format!("proxy_cookie_flags: неизвестный флаг ({raw})")))
            }
        };
        flags |= bit;
    }
    if flags == 0 {
        return Err(placed.invalid("proxy_cookie_flags: нет флагов"));
    }
    Ok(CookieFlagsRule { cookie, flags })
}

fn ssl_once(draft: &mut ProxyDraft, name: &str, placed: &Placed) -> Result<(), ConfigError> {
    seen_once(&mut draft.ssl_seen, name, placed)
}

fn seen_once(seen: &mut Vec<String>, name: &str, placed: &Placed) -> Result<(), ConfigError> {
    if seen.iter().any(|item| item == name) {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    seen.push(name.to_string());
    Ok(())
}

/// Like nginx slot setters: запись одной директивы буферизации на уровне
/// контекста не допускается (на дочернем уровне — унаследованное значение
/// свободно перекрывается).
fn buffer_once(draft: &mut ProxyDraft, name: &str, placed: &Placed) -> Result<(), ConfigError> {
    if draft.buffer_seen.iter().any(|item| item == name) {
        return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
    }
    draft.buffer_seen.push(name.to_string());
    Ok(())
}

/// Один положительный размер для директив буферизации.
fn proxy_buffer_size(name: &str, args: &[String], placed: &Placed) -> Result<usize, ConfigError> {
    let [value] = args else {
        return Err(placed.invalid(format!("{name}: один размер")));
    };
    if value == "off" {
        return Err(placed.invalid(format!("{name}: не размер (off)")));
    }
    let size =
        parse_size(value).map_err(|_| placed.invalid(format!("{name}: не размер ({value})")))?;
    if size == 0 {
        return Err(placed.invalid(format!("{name}: размер должен быть больше 0")));
    }
    usize::try_from(size).map_err(|_| placed.invalid(format!("{name}: слишком большой размер")))
}

fn parse_proxy_protocols(args: &[String], placed: &Placed) -> Result<(bool, bool), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("proxy_ssl_protocols пуст"));
    }
    let mut tls12 = false;
    let mut tls13 = false;
    for arg in args {
        match arg.as_str() {
            "TLSv1.2" => tls12 = true,
            "TLSv1.3" => tls13 = true,
            "TLSv1" | "TLSv1.1" | "SSLv2" | "SSLv3" => {
                return Err(placed.invalid("proxy_ssl_protocols: TLS ниже 1.2 не принимается"));
            }
            _ => return Err(placed.invalid(format!("proxy_ssl_protocols: {arg}"))),
        }
    }
    if !tls12 && !tls13 {
        return Err(placed.invalid("proxy_ssl_protocols пуст"));
    }
    Ok((tls12, tls13))
}

fn parse_cache_valid(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    if args.len() < 2 {
        return Err(placed.invalid("proxy_cache_valid: код и время"));
    }
    let time =
        parse_time(args.last().unwrap()).map_err(|_| placed.invalid("proxy_cache_valid: время"))?;
    let time = check_duration("proxy_cache_valid", time).map_err(|err| placed.wrap(err))?;
    let mut codes = Vec::new();
    let mut any = false;
    for arg in &args[..args.len() - 1] {
        if arg == "any" {
            any = true;
            continue;
        }
        let code: u16 = arg
            .parse()
            .map_err(|_| placed.invalid("proxy_cache_valid: код"))?;
        if !(100..600).contains(&code) {
            return Err(placed.invalid("proxy_cache_valid: код"));
        }
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.is_empty() && !any {
        return Err(placed.invalid("proxy_cache_valid: код"));
    }
    if !draft.valid_here {
        draft.cache_valid.clear();
        draft.valid_here = true;
        draft.cache_valid_set = true;
    }
    draft.cache_valid.push(CacheTime { codes, any, time });
    Ok(())
}

fn parse_cache_key(
    text: &str,
    known: &HashSet<String>,
    placed: &Placed,
) -> Result<vars::Template, ConfigError> {
    let mut known = known.clone();
    known.insert("proxy_host".to_string());
    vars::parse_template(text, false, &known).map_err(|err| placed.invalid(err))
}

fn parse_app_cache(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if draft.cache_local {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    let value = one_string(args, placed)?;
    if value == "off" {
        draft.cache_zone = Some(None);
    } else if zone_name(&value) {
        draft.cache_zone = Some(Some(value));
    } else {
        return Err(placed.invalid(format!("{name}: зона или off")));
    }
    draft.cache_local = true;
    Ok(())
}

fn parse_app_cache_valid(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: код и время")));
    }
    let time =
        parse_time(args.last().unwrap()).map_err(|_| placed.invalid(format!("{name}: время")))?;
    let time = check_duration(name, time).map_err(|err| placed.wrap(err))?;
    let mut codes = Vec::new();
    let mut any = false;
    if args.len() == 1 {
        codes.extend_from_slice(&[200, 301, 302]);
    } else {
        for arg in &args[..args.len() - 1] {
            if arg == "any" {
                any = true;
                continue;
            }
            let code: u16 = arg
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: код")))?;
            if !(100..600).contains(&code) {
                return Err(placed.invalid(format!("{name}: код")));
            }
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        if codes.is_empty() && !any {
            return Err(placed.invalid(format!("{name}: код")));
        }
    }
    if !draft.cache_valid_local {
        draft.cache_valid.clear();
        draft.cache_valid_local = true;
    }
    draft.cache_valid.push(CacheTime { codes, any, time });
    Ok(())
}

fn parse_app_cache_methods(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} без аргументов")));
    }
    if !draft.cache_methods_local {
        draft.cache_methods = Some(Vec::new());
        draft.cache_methods_local = true;
    }
    let list = draft.cache_methods.get_or_insert_with(Vec::new);
    for arg in args {
        match arg.as_str() {
            "GET" | "HEAD" | "POST" => {
                if !list.iter().any(|item| item == arg) {
                    list.push(arg.clone());
                }
            }
            _ => return Err(placed.invalid(format!("{arg} ещё не принимается"))),
        }
    }
    Ok(())
}

fn parse_cache_methods(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("proxy_cache_methods без аргументов"));
    }
    if !draft.methods_here {
        draft.cache_methods = Some(Vec::new());
        draft.methods_here = true;
    }
    let list = draft.cache_methods.get_or_insert_with(Vec::new);
    for arg in args {
        match arg.as_str() {
            "GET" | "HEAD" | "POST" => {
                if !list.iter().any(|item| item == arg) {
                    list.push(arg.clone());
                }
            }
            _ => return Err(placed.invalid(format!("{arg} ещё не принимается"))),
        }
    }
    Ok(())
}

/// Разобрать `proxy_cache_bypass`/`proxy_no_cache`: каждый аргумент — свой
/// шаблон со переменными. На уровне, где директива задана, массив заменяет
/// унаследованный целиком; несколько директив одного уровня накапливаются.
/// Некорректная переменная отвергается уже на этапе загрузки конфига.
fn parse_cache_predicate(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    values: &mut Vec<vars::Template>,
    here: &mut bool,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен хотя бы один аргумент")));
    }
    let mut known = known.clone();
    known.insert("proxy_host".to_string());
    let mut parsed = Vec::with_capacity(args.len());
    for arg in args {
        parsed.push(vars::parse_template(arg, false, &known).map_err(|err| placed.invalid(err))?);
    }
    if !*here {
        values.clear();
        *here = true;
    }
    values.extend(parsed);
    Ok(())
}

fn parse_app_cache_stale(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} без аргументов")));
    }
    if !draft.cache_stale_local {
        draft.cache_stale_error = false;
        draft.cache_stale_timeout = false;
        draft.cache_stale_invalid_header = false;
        draft.cache_stale_updating = false;
        draft.cache_stale_http_500 = false;
        draft.cache_stale_http_502 = false;
        draft.cache_stale_http_503 = false;
        draft.cache_stale_http_504 = false;
        draft.cache_stale_http_403 = false;
        draft.cache_stale_http_404 = false;
        draft.cache_stale_http_429 = false;
        draft.cache_stale_off_local = false;
        draft.cache_stale_local = true;
    }
    let mut off = false;
    for arg in args {
        match arg.as_str() {
            "off" => off = true,
            "error" | "timeout" | "invalid_header" | "updating" | "http_500" | "http_502"
            | "http_503" | "http_504" | "http_403" | "http_404" | "http_429" => {}
            _ => return Err(placed.invalid(format!("{arg} ещё не принимается"))),
        }
    }
    if off || draft.cache_stale_off_local {
        draft.cache_stale_off_local = true;
        draft.cache_stale_error = false;
        draft.cache_stale_timeout = false;
        draft.cache_stale_invalid_header = false;
        draft.cache_stale_updating = false;
        draft.cache_stale_http_500 = false;
        draft.cache_stale_http_502 = false;
        draft.cache_stale_http_503 = false;
        draft.cache_stale_http_504 = false;
        draft.cache_stale_http_403 = false;
        draft.cache_stale_http_404 = false;
        draft.cache_stale_http_429 = false;
        return Ok(());
    }
    for arg in args {
        match arg.as_str() {
            "error" => draft.cache_stale_error = true,
            "timeout" => draft.cache_stale_timeout = true,
            "invalid_header" => draft.cache_stale_invalid_header = true,
            "updating" => draft.cache_stale_updating = true,
            "http_500" => draft.cache_stale_http_500 = true,
            "http_502" => draft.cache_stale_http_502 = true,
            "http_503" => draft.cache_stale_http_503 = true,
            "http_504" => draft.cache_stale_http_504 = true,
            "http_403" => draft.cache_stale_http_403 = true,
            "http_404" => draft.cache_stale_http_404 = true,
            "http_429" => draft.cache_stale_http_429 = true,
            _ => unreachable!("terms validated above"),
        }
    }
    Ok(())
}

fn parse_cache_stale(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("proxy_cache_use_stale без аргументов"));
    }
    if !draft.stale_here {
        draft.stale_error = false;
        draft.stale_timeout = false;
        draft.stale_invalid_header = false;
        draft.stale_updating = false;
        draft.stale_http_500 = false;
        draft.stale_http_502 = false;
        draft.stale_http_503 = false;
        draft.stale_http_504 = false;
        draft.stale_http_403 = false;
        draft.stale_http_404 = false;
        draft.stale_http_429 = false;
        draft.stale_off_here = false;
        draft.stale_here = true;
    }
    // Сначала проверяем все термины: неизвестный обязан быть ошибкой
    // конфигурации даже рядом с `off` (nginx валидирует каждый аргумент).
    let mut off = false;
    for arg in args {
        match arg.as_str() {
            "off" => off = true,
            "error" | "timeout" | "invalid_header" | "updating" | "http_500" | "http_502"
            | "http_503" | "http_504" | "http_403" | "http_404" | "http_429" => {}
            _ => return Err(placed.invalid(format!("{arg} ещё не принимается"))),
        }
    }
    if off || draft.stale_off_here {
        draft.stale_off_here = true;
        draft.stale_error = false;
        draft.stale_timeout = false;
        draft.stale_invalid_header = false;
        draft.stale_updating = false;
        draft.stale_http_500 = false;
        draft.stale_http_502 = false;
        draft.stale_http_503 = false;
        draft.stale_http_504 = false;
        draft.stale_http_403 = false;
        draft.stale_http_404 = false;
        draft.stale_http_429 = false;
        return Ok(());
    }
    for arg in args {
        match arg.as_str() {
            "error" => draft.stale_error = true,
            "timeout" => draft.stale_timeout = true,
            "invalid_header" => draft.stale_invalid_header = true,
            "updating" => draft.stale_updating = true,
            "http_500" => draft.stale_http_500 = true,
            "http_502" => draft.stale_http_502 = true,
            "http_503" => draft.stale_http_503 = true,
            "http_504" => draft.stale_http_504 = true,
            "http_403" => draft.stale_http_403 = true,
            "http_404" => draft.stale_http_404 = true,
            "http_429" => draft.stale_http_429 = true,
            _ => unreachable!("terms validated above"),
        }
    }
    Ok(())
}

fn parse_mirror(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    let value = one_string(args, placed)?;
    if value == "off" {
        draft.mirror = None;
        return Ok(());
    }
    if value.contains('$') {
        return Err(placed.invalid("mirror ещё не принимается"));
    }
    let path = value.split('?').next().unwrap_or("");
    if !path.starts_with('/')
        || path.contains('\\')
        || path.bytes().any(|byte| byte == 0)
        || path.split('/').any(|part| part == "..")
    {
        return Err(placed.invalid("mirror: URI или off"));
    }
    draft.mirror = Some(value);
    Ok(())
}

fn parse_cache_path(
    directive: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
) -> Result<Arc<CacheZone>, ConfigError> {
    let Some(path_text) = args.first() else {
        return Err(placed.invalid(format!("{directive}: путь")));
    };
    if path_text.contains('=') {
        return Err(placed.invalid(format!("{directive}: путь")));
    }
    reject_var_path(path_text, placed, directive)?;
    let path = config_file(base, path_text, placed, directive)?;
    if path
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(placed.invalid(format!("{directive}: путь")));
    }
    let mut zone_name_text = None;
    let mut declared = None;
    let mut max_size = None;
    // nginx: `inactive` по умолчанию 600s (`ngx_http_file_cache.c:2407`).
    // Прямые `CacheZone::open(..., None, ...)` в тестах это не меняет:
    // None по-прежнему означает «без срока».
    let mut inactive = Some(Duration::from_secs(600));
    let mut inactive_seen = false;
    let mut levels = Vec::new();
    let mut temp_seen = false;
    let mut use_temp_path = true;
    let mut loader_files = None;
    let mut loader_sleep = None;
    let mut loader_threshold = None;
    let mut manager_files = None;
    let mut manager_sleep = None;
    let mut manager_threshold = None;
    let mut min_free = None;
    for arg in &args[1..] {
        if let Some(rest) = arg.strip_prefix("keys_zone=") {
            if zone_name_text.is_some() {
                return Err(placed.invalid("keys_zone повторяется"));
            }
            let Some((name, size)) = rest.split_once(':') else {
                return Err(placed.invalid("keys_zone=имя:размер"));
            };
            if !zone_name(name) {
                return Err(placed.invalid("имя zone"));
            }
            let size = parse_size(size).map_err(|_| placed.invalid("размер zone"))?;
            if size == 0 {
                return Err(placed.invalid("размер zone 0"));
            }
            zone_name_text = Some(name.to_string());
            declared = Some(size);
        } else if let Some(rest) = arg.strip_prefix("max_size=") {
            if max_size.is_some() {
                return Err(placed.invalid("max_size повторяется"));
            }
            let size = parse_size(rest).map_err(|_| placed.invalid("max_size"))?;
            if size == 0 {
                return Err(placed.invalid("max_size 0"));
            }
            max_size = Some(size);
        } else if let Some(rest) = arg.strip_prefix("inactive=") {
            if inactive_seen {
                return Err(placed.invalid("inactive повторяется"));
            }
            inactive_seen = true;
            let time = parse_time(rest).map_err(|_| placed.invalid("inactive"))?;
            if time.is_zero() {
                return Err(placed.invalid("inactive 0"));
            }
            inactive = Some(time);
        } else if let Some(rest) = arg.strip_prefix("loader_files=") {
            if loader_files.is_some() {
                return Err(placed.invalid("loader_files повторяется"));
            }
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!(
                    "loader_files: целое десятичное число без знака и суффикса ({rest})"
                )));
            }
            let files: u64 = rest
                .parse()
                .map_err(|_| placed.invalid(format!("loader_files: вне диапазона u64 ({rest})")))?;
            let files = usize::try_from(files).map_err(|_| {
                placed.invalid(format!("loader_files: вне диапазона usize ({rest})"))
            })?;
            loader_files = Some(files);
        } else if let Some(rest) = arg.strip_prefix("loader_sleep=") {
            if loader_sleep.is_some() {
                return Err(placed.invalid("loader_sleep повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("loader_sleep: не время ({rest})")))?;
            loader_sleep = Some(time);
        } else if let Some(rest) = arg.strip_prefix("loader_threshold=") {
            if loader_threshold.is_some() {
                return Err(placed.invalid("loader_threshold повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("loader_threshold: не время ({rest})")))?;
            loader_threshold = Some(time);
        } else if let Some(rest) = arg.strip_prefix("manager_files=") {
            if manager_files.is_some() {
                return Err(placed.invalid("manager_files повторяется"));
            }
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!(
                    "manager_files: целое десятичное число без знака и суффикса ({rest})"
                )));
            }
            let files: u64 = rest.parse().map_err(|_| {
                placed.invalid(format!("manager_files: вне диапазона u64 ({rest})"))
            })?;
            let files = usize::try_from(files).map_err(|_| {
                placed.invalid(format!("manager_files: вне диапазона usize ({rest})"))
            })?;
            manager_files = Some(files);
        } else if let Some(rest) = arg.strip_prefix("manager_sleep=") {
            if manager_sleep.is_some() {
                return Err(placed.invalid("manager_sleep повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("manager_sleep: не время ({rest})")))?;
            manager_sleep = Some(time);
        } else if let Some(rest) = arg.strip_prefix("manager_threshold=") {
            if manager_threshold.is_some() {
                return Err(placed.invalid("manager_threshold повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("manager_threshold: не время ({rest})")))?;
            manager_threshold = Some(time);
        } else if let Some(rest) = arg.strip_prefix("min_free=") {
            if min_free.is_some() {
                return Err(placed.invalid("min_free повторяется"));
            }
            // `ngx_parse_offset` не принимает знак; `u64::from_str` в Rust
            // допускает ведущий '+', поэтому отвергаем его явно.
            if rest.starts_with(['+', '-']) {
                return Err(placed.invalid(format!("min_free: не размер ({rest})")));
            }
            let size = parse_size(rest)
                .map_err(|_| placed.invalid(format!("min_free: не размер ({rest})")))?;
            min_free = Some(size);
        } else if let Some(rest) = arg.strip_prefix("levels=") {
            if !levels.is_empty() {
                return Err(placed.invalid("levels повторяется"));
            }
            levels = parse_levels(rest)
                .map_err(|_| placed.invalid(format!("{arg} ещё не принимается")))?;
        } else if let Some(rest) = arg.strip_prefix("use_temp_path=") {
            if temp_seen {
                return Err(placed.invalid("use_temp_path повторяется"));
            }
            temp_seen = true;
            if rest == "on" {
                use_temp_path = true;
            } else if rest == "off" {
                use_temp_path = false;
            } else {
                return Err(placed.invalid("use_temp_path: on или off"));
            }
        } else {
            return Err(placed.invalid(format!("{arg} ещё не принимается")));
        }
    }
    let name = zone_name_text.ok_or_else(|| placed.invalid(format!("{directive}: keys_zone")))?;
    let declared = declared.unwrap_or(0);
    let mut zone = CacheZone::open(name, declared, path, max_size, inactive, levels);
    zone.set_use_temp_path(use_temp_path);
    // Свежая зона ещё не опубликована: уникальная ссылка позволяет задать
    // простые поля политики loader до того, как зону начнут разделять локации.
    let policy = Arc::get_mut(&mut zone).expect("свежая CacheZone должна быть уникальной");
    let files = loader_files.unwrap_or(policy.loader_files);
    let sleep = loader_sleep.unwrap_or(policy.loader_sleep);
    let threshold = loader_threshold.unwrap_or(policy.loader_threshold);
    policy.set_loader_policy(files, sleep, threshold);
    let files = manager_files.unwrap_or(policy.manager_files);
    let sleep = manager_sleep.unwrap_or(policy.manager_sleep);
    let threshold = manager_threshold.unwrap_or(policy.manager_threshold);
    policy.set_manager_policy(files, sleep, threshold);
    let bytes = min_free.unwrap_or(policy.min_free_bytes);
    policy.set_min_free(bytes);
    Ok(zone)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CachePathKind {
    Proxy,
    Fastcgi,
    Scgi,
    Uwsgi,
}

impl CachePathKind {
    fn bit(self) -> u8 {
        match self {
            Self::Proxy => 1,
            Self::Fastcgi => 2,
            Self::Scgi => 4,
            Self::Uwsgi => 8,
        }
    }
}

/// `proxy_cache_path`, `fastcgi_cache_path`, `scgi_cache_path` и
/// `uwsgi_cache_path` кладут зоны в одну карту. Повтор имени той же
/// директивы — ошибка, даже если путь и размер совпадают. Повтор между
/// разными директивами допустим только если путь и размер `keys_zone`
/// совпадают: тогда остаётся уже открытая зона и один manager.
fn remember_cache_zone(
    caches: &mut BTreeMap<String, Arc<CacheZone>>,
    claims: &mut BTreeMap<String, u8>,
    zone: Arc<CacheZone>,
    kind: CachePathKind,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if let Some(existing) = caches.get(zone.name()) {
        let claimed = claims.get(zone.name()).copied().unwrap_or(0);
        if claimed & kind.bit() != 0 {
            return Err(placed.invalid(format!("zone {} повторяется", zone.name())));
        }
        if existing.path() == zone.path() && existing.declared == zone.declared {
            claims.insert(zone.name().to_string(), claimed | kind.bit());
            return Ok(());
        }
        return Err(placed.invalid(format!("zone {} повторяется", zone.name())));
    }
    claims.insert(zone.name().to_string(), kind.bit());
    caches.insert(zone.name().to_string(), zone);
    Ok(())
}

fn require_one_app_cache(
    draft: &ProtoDraft,
    location: &BuiltLocation,
    caches: &BTreeMap<String, Arc<CacheZone>>,
    kind: crate::apps::Kind,
    directive: &str,
    pass: &str,
) -> Result<(), ConfigError> {
    if let Some(Some(name)) = &draft.cache_zone {
        if !caches.contains_key(name) {
            return Err(ConfigError::Invalid(format!("нет zone {name}")));
        }
    }
    if draft.cache_local && draft.cache_zone.as_ref().is_some_and(|zone| zone.is_some()) {
        let matched = location
            .app
            .as_ref()
            .is_some_and(|parsed| parsed.kind == kind);
        if !matched {
            return Err(ConfigError::Invalid(format!(
                "{directive}: location без {pass}"
            )));
        }
    }
    Ok(())
}

fn require_app_cache_location(
    location: &BuiltLocation,
    caches: &BTreeMap<String, Arc<CacheZone>>,
) -> Result<(), ConfigError> {
    require_one_app_cache(
        &location.app_draft.fastcgi,
        location,
        caches,
        crate::apps::Kind::Fastcgi,
        "fastcgi_cache",
        "fastcgi_pass",
    )?;
    require_one_app_cache(
        &location.app_draft.scgi,
        location,
        caches,
        crate::apps::Kind::Scgi,
        "scgi_cache",
        "scgi_pass",
    )?;
    require_one_app_cache(
        &location.app_draft.uwsgi,
        location,
        caches,
        crate::apps::Kind::Uwsgi,
        "uwsgi_cache",
        "uwsgi_pass",
    )?;
    Ok(())
}

fn parse_levels(text: &str) -> Result<Vec<u8>, ()> {
    if text.is_empty() {
        return Err(());
    }
    let mut out = Vec::new();
    for part in text.split(':') {
        let level = match part {
            "1" => 1,
            "2" => 2,
            _ => return Err(()),
        };
        out.push(level);
    }
    let width: usize = out.iter().map(|level| usize::from(*level)).sum();
    if out.is_empty() || out.len() > 3 || width > 32 {
        return Err(());
    }
    Ok(out)
}

fn proxy_time(name: &str, args: &[String], placed: &Placed) -> Result<Duration, ConfigError> {
    let value = one_time(args, placed)?;
    check_duration(name, value).map_err(|err| placed.wrap(err))
}

/// `proxy_cache_lock_timeout`/`proxy_cache_lock_age` — msec-поля nginx
/// (`ngx_conf_set_msec_slot`): допускают `0`, миллисекунды и единицы
/// `parse_time` (s/m/h/d/w/M/y). Потолок в 365 дней — только защита
/// таймеров от переполнения, а не nginx-ограничение.
fn cache_lock_time(name: &str, args: &[String], placed: &Placed) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value > Duration::from_secs(365 * 24 * 60 * 60) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

/// `keepalive_timeout` внутри upstream — msec-слот nginx
/// (`ngx_conf_set_msec_slot` в keepalive-модуле): допускает `0`
/// (без таймаута), миллисекунды и единицы `parse_time`. Потолок 365 дней —
/// защита таймеров, не ограничение nginx.
fn upstream_keepalive_time(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value > Duration::from_secs(365 * 24 * 60 * 60) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

fn header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

fn header_val(directive: &str, text: &str, placed: &Placed) -> Result<HeaderVal, ConfigError> {
    if text
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid(format!("{directive}: перевод строки в значении")));
    }
    match text {
        "$proxy_host" => Ok(HeaderVal::ProxyHost),
        "$host" => Ok(HeaderVal::Host),
        "$remote_addr" => Ok(HeaderVal::RemoteAddr),
        "$proxy_add_x_forwarded_for" => Ok(HeaderVal::ForwardedFor),
        other => {
            if let Some(rest) = other.strip_prefix("$http_") {
                if rest.is_empty()
                    || !rest
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return Err(placed.invalid(format!("{directive}: $http_")));
                }
                return Ok(HeaderVal::Http(rest.replace('_', "-")));
            }
            if other.contains('$') {
                return Err(
                    placed.invalid(format!("{directive}: эта переменная ещё не принимается"))
                );
            }
            Ok(HeaderVal::Literal(other.to_string()))
        }
    }
}

/// `proxy_method`: литерал проверяется как HTTP-token сразу; шаблон
/// (nginx 1.11.6+) разбирается как complex value и проверяется на допустимые
/// литеральные части. Пустое/пробельное/управляющее значение — ошибка.
fn parse_proxy_method(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::ProxyMethod, ConfigError> {
    if text.is_empty() {
        return Err(placed.invalid("proxy_method: пустой метод"));
    }
    if !text.contains('$') {
        let method = hyper::Method::from_bytes(text.as_bytes()).map_err(|_| {
            placed.invalid(format!("proxy_method: недопустимый HTTP-метод ({text})"))
        })?;
        return Ok(crate::proxy::ProxyMethod::Literal(method));
    }
    let template = vars::parse_template(text, false, known)
        .map_err(|message| placed.invalid(format!("proxy_method: {message}")))?;
    if !method_template_literal_ok(text) {
        return Err(placed.invalid("proxy_method: недопустимый HTTP-метод"));
    }
    Ok(crate::proxy::ProxyMethod::Template(template))
}

/// Литеральные куски шаблона метода — только символы HTTP-token (RFC 7230
/// tchar); `$var`/`${var}` пропускаются. Защищает от пробелов и CRLF в
/// request-line (в т.ч. после подстановки).
fn method_template_literal_ok(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    while at < bytes.len() {
        if bytes[at] == b'$' {
            at += 1;
            if at < bytes.len() && bytes[at] == b'{' {
                match text[at..].find('}') {
                    Some(end) => at += end + 1,
                    None => return false,
                }
            } else {
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
            }
            continue;
        }
        if !method_token_byte(bytes[at]) {
            return false;
        }
        at += 1;
    }
    true
}

fn method_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

fn parse_upstream(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    inherited_resolver: Option<&Arc<crate::dns::Resolver>>,
    inherited_resolver_timeout: Duration,
    http_context: bool,
) -> Result<(String, Arc<Group>, Option<UpstreamZoneDecl>), ConfigError> {
    let name = one_string(args, placed)?;
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.')
        || name.contains('$')
    {
        return Err(placed.invalid("имя upstream"));
    }
    let mut specs = Vec::new();
    let mut resolver_spec: Option<ResolverSpec> = None;
    let mut resolver_timeout: Option<Duration> = None;
    let mut resolver_off = false;
    let mut keepalive = 0u32;
    let mut keepalive_set = false;
    let mut keepalive_timeout = None;
    let mut keepalive_time = None;
    let mut keepalive_requests = None;
    let mut balance = None;
    let mut sticky = None;
    let mut zone = None;
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "server" => {
                specs.push(parse_peer(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "resolver" => {
                if !http_context {
                    return Err(placed.invalid("resolver допустим только в http upstream"));
                }
                if resolver_spec.is_some() || resolver_off {
                    return Err(placed.invalid("resolver повторяется"));
                }
                if resolver_is_off(args) {
                    resolver_off = true;
                } else {
                    resolver_spec = Some(parse_resolver(args, &placed)?);
                }
            }
            Stmt::Dir { name, args, .. } if name == "resolver_timeout" => {
                if !http_context {
                    return Err(placed.invalid("resolver_timeout допустим только в http upstream"));
                }
                if resolver_timeout.is_some() {
                    return Err(placed.invalid("resolver_timeout повторяется"));
                }
                resolver_timeout = Some(parse_resolver_timeout(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "keepalive" => {
                if keepalive_set {
                    return Err(placed.invalid("keepalive повторяется"));
                }
                keepalive_set = true;
                keepalive = one_u32(args, &placed)?;
                if keepalive == 0 || keepalive > MAX_CONNECTIONS {
                    return Err(placed.invalid("keepalive вне диапазона"));
                }
            }
            Stmt::Dir { name, args, .. } if name == "keepalive_timeout" => {
                if keepalive_timeout.is_some() {
                    return Err(placed.invalid("keepalive_timeout повторяется"));
                }
                keepalive_timeout = Some(upstream_keepalive_time(name, args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "keepalive_time" => {
                if keepalive_time.is_some() {
                    return Err(placed.invalid("keepalive_time повторяется"));
                }
                keepalive_time = Some(upstream_keepalive_time(name, args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "keepalive_requests" => {
                if keepalive_requests.is_some() {
                    return Err(placed.invalid("keepalive_requests повторяется"));
                }
                let value = one_u32(args, &placed)?;
                if value == 0 {
                    return Err(placed.invalid("keepalive_requests вне диапазона"));
                }
                keepalive_requests = Some(value);
            }
            Stmt::Dir { name, args, .. } if name == "hash" => {
                set_balance(&mut balance, parse_hash(args, &placed)?, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "ip_hash" => {
                if !args.is_empty() {
                    return Err(placed.invalid("ip_hash без аргументов"));
                }
                set_balance(&mut balance, Balance::IpHash, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "least_conn" => {
                if !args.is_empty() {
                    return Err(placed.invalid("least_conn без аргументов"));
                }
                set_balance(&mut balance, Balance::LeastConn, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "random" => {
                set_balance(&mut balance, parse_random(args, &placed)?, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "least_time" => {
                set_balance(&mut balance, parse_least_time(args, &placed)?, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "sticky" => {
                if sticky.is_some() {
                    return Err(placed.invalid("sticky повторяется"));
                }
                sticky = Some(parse_sticky(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "zone" => {
                if zone.is_some() {
                    return Err(placed.invalid("zone повторяется"));
                }
                zone = Some(parse_upstream_zone(args, &placed)?);
            }
            other => return Err(reject(other)),
        }
    }
    if specs.is_empty() {
        return Err(placed.invalid("upstream без серверов"));
    }
    // nginx 1.27.3: an upstream-local `resolver` creates its own resolver
    // instance; without one the http-level resolver (and its timeout) is
    // inherited. `resolver_timeout` inside the upstream overrides the timeout
    // of the resolver used by this upstream's dynamic peers.
    let resolver: Option<Arc<crate::dns::Resolver>> = if http_context {
        match (&resolver_spec, resolver_timeout, inherited_resolver) {
            _ if resolver_off => None,
            (Some(spec), local_timeout, _) => Some(Arc::new(crate::dns::Resolver::new(
                crate::dns::ResolverConfig {
                    nameservers: spec.nameservers.clone(),
                    timeout: local_timeout.unwrap_or(inherited_resolver_timeout),
                    ipv6: spec.ipv6,
                    ipv4: spec.ipv4,
                    valid: spec.valid,
                    cache_capacity: crate::dns::ResolverConfig::DEFAULT_CACHE_CAPACITY,
                },
            ))),
            (None, Some(local_timeout), Some(inherited)) => {
                let mut config = inherited.config().clone();
                config.timeout = local_timeout;
                Some(Arc::new(crate::dns::Resolver::new(config)))
            }
            (None, _, Some(inherited)) => Some(Arc::clone(inherited)),
            (None, _, None) => None,
        }
    } else {
        None
    };
    let mut peers = Vec::new();
    for spec in specs {
        let PeerSpec {
            address,
            weight,
            max_fails,
            fail_timeout,
            backup,
            down,
            route,
            resolve,
            service,
            placed,
        } = spec;
        if let Some(service) = service.as_deref() {
            if service.is_empty() {
                return Err(placed.invalid(format!("server {address}: service пуст")));
            }
            if !resolve {
                return Err(placed.invalid(format!("server {address}: service требует resolve")));
            }
            if !http_context {
                return Err(placed.invalid(format!(
                    "server {address}: service допустим только в http upstream"
                )));
            }
        }
        // `resolve` on a numeric address is ignored by nginx (the address is
        // already known); it does not become a DNS-backed slot.
        if let Some(path) = unix_socket_suffix(&address) {
            if !http_context {
                return Err(placed.invalid(format!(
                    "server {address}: unix-сокет поддерживается только в http upstream"
                )));
            }
            if resolve {
                return Err(placed.invalid(format!(
                    "server {address}: resolve несовместим с unix-сокетом"
                )));
            }
            if service.is_some() {
                return Err(
                    placed.invalid(format!("server {address}: service требует доменное имя"))
                );
            }
            if path.is_empty()
                || !path.starts_with('/')
                || path
                    .bytes()
                    .any(|byte| byte == 0 || byte.is_ascii_control())
            {
                return Err(placed.invalid(format!("server {address}: unix:/путь к сокету")));
            }
            peers.push(Peer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                weight,
                max_fails,
                fail_timeout,
                backup,
                down,
                route,
                dynamic: None,
                unix: Some(PathBuf::from(path)),
            });
            continue;
        }
        if !resolve {
            if let Ok(addr) = socket_from_host(&address) {
                peers.push(Peer {
                    addr,
                    weight,
                    max_fails,
                    fail_timeout,
                    backup,
                    down,
                    route,
                    dynamic: None,
                    unix: None,
                });
                continue;
            }
        } else if let Ok(addr) = numeric_socket_with_port(&address, 80) {
            if service.is_some() {
                return Err(
                    placed.invalid(format!("server {address}: service требует доменное имя"))
                );
            }
            peers.push(Peer {
                addr,
                weight,
                max_fails,
                fail_timeout,
                backup,
                down,
                route,
                dynamic: None,
                unix: None,
            });
            continue;
        }
        let Some((host, port)) = hostname_with_port(&address) else {
            return Err(placed.invalid("адрес сервера"));
        };
        if service.is_some() && port.is_some() {
            return Err(placed.invalid(format!("server {address}: service несовместим с портом")));
        }
        let port = port.unwrap_or(80);
        if resolve {
            if !http_context {
                return Err(placed.invalid(format!(
                    "server {address}: resolve допустим только в http upstream"
                )));
            }
            let Some(resolver) = resolver.as_ref() else {
                return Err(placed.invalid(format!(
                    "server {address}: resolve требует resolver в http или upstream"
                )));
            };
            let dynamic = if let Some(service) = service {
                crate::proxy::DynamicPeer::with_service(host, service, Arc::clone(resolver))
            } else {
                crate::proxy::DynamicPeer::new(host, port, Arc::clone(resolver))
            };
            peers.push(Peer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                weight,
                max_fails,
                fail_timeout,
                backup,
                down,
                route,
                dynamic: Some(dynamic),
                unix: None,
            });
        } else {
            // Without `resolve` the hostname is still resolved once at
            // configuration load with the OS resolver, even if the block (or
            // http) has a `resolver` directive.
            let addrs = os_resolve_host(&host, port)
                .map_err(|err| placed.invalid(format!("адрес сервера {address}: {err}")))?;
            if addrs.is_empty() {
                return Err(placed.invalid(format!("адрес сервера {address}: нет адресов")));
            }
            for addr in addrs {
                peers.push(Peer {
                    addr,
                    weight,
                    max_fails,
                    fail_timeout,
                    backup,
                    down,
                    route: route.clone(),
                    dynamic: None,
                    unix: None,
                });
            }
        }
    }
    Ok((
        name,
        Group::new(
            peers,
            keepalive,
            keepalive_timeout.unwrap_or(Duration::from_secs(60)),
            keepalive_time.unwrap_or(Duration::from_secs(60 * 60)),
            keepalive_requests.unwrap_or(1000),
            balance.unwrap_or(Balance::RoundRobin),
            sticky,
        ),
        zone,
    ))
}

struct UpstreamZoneDecl {
    name: String,
    size: Option<u64>,
    placed: Placed,
}

fn parse_upstream_zone(args: &[String], placed: &Placed) -> Result<UpstreamZoneDecl, ConfigError> {
    let Some(name) = args.first() else {
        return Err(placed.invalid("zone без имени"));
    };
    if args.len() > 2 {
        return Err(placed.invalid("zone: имя и необязательный размер"));
    }
    if name.is_empty()
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
        || name.contains('$')
    {
        return Err(placed.invalid("zone: имя"));
    }
    let size = if let Some(text) = args.get(1) {
        let size =
            parse_size(text).map_err(|_| placed.invalid(format!("zone: не размер ({text})")))?;
        if size == 0 {
            return Err(placed.invalid("zone: размер"));
        }
        Some(size)
    } else {
        None
    };
    Ok(UpstreamZoneDecl {
        name: name.clone(),
        size,
        placed: placed.clone(),
    })
}

fn finish_upstream_zones(decls: &[UpstreamZoneDecl]) -> Result<(), ConfigError> {
    let mut sizes = BTreeMap::new();
    for decl in decls {
        let Some(size) = decl.size else {
            continue;
        };
        if let Some(prev) = sizes.get(&decl.name) {
            if *prev != size {
                return Err(decl
                    .placed
                    .invalid(format!("zone {}: размер не совпадает", decl.name)));
            }
        } else {
            sizes.insert(decl.name.clone(), size);
        }
    }
    for decl in decls {
        if !sizes.contains_key(&decl.name) {
            return Err(decl
                .placed
                .invalid(format!("zone {}: нужен размер", decl.name)));
        }
    }
    Ok(())
}

fn set_balance(
    slot: &mut Option<Balance>,
    next: Balance,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(placed.invalid("в upstream один способ выбора"));
    }
    *slot = Some(next);
    Ok(())
}

fn parse_hash(args: &[String], placed: &Placed) -> Result<Balance, ConfigError> {
    let key = match args.first().map(String::as_str) {
        Some("$request_uri") => HashKey::RequestUri,
        Some("$uri") => HashKey::Uri,
        Some("$remote_addr") => HashKey::RemoteAddr,
        Some(other) if other.starts_with("$arg_") => {
            let name = &other[5..];
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(placed.invalid("hash: аргумент"));
            }
            HashKey::Arg(name.to_string())
        }
        Some(_) => return Err(placed.invalid("hash: эта переменная ещё не принимается")),
        None => return Err(placed.invalid("hash: ключ")),
    };
    let consistent = match args.get(1).map(String::as_str) {
        None => false,
        Some("consistent") if args.len() == 2 => true,
        _ => return Err(placed.invalid("hash: consistent")),
    };
    Ok(Balance::Hash { key, consistent })
}

fn parse_random(args: &[String], placed: &Placed) -> Result<Balance, ConfigError> {
    let two = match args {
        [] => RandomTwo::No,
        [word] if word == "two" => RandomTwo::Conn,
        [word, second] if word == "two" && second == "least_conn" => RandomTwo::Conn,
        [word, second] if word == "two" && second == "least_time=header" => RandomTwo::Header,
        [word, second] if word == "two" && second == "least_time=last_byte" => RandomTwo::LastByte,
        _ => return Err(placed.invalid("random")),
    };
    Ok(Balance::Random { two })
}

fn parse_least_time(args: &[String], placed: &Placed) -> Result<Balance, ConfigError> {
    let (mode, rest) = match args {
        [mode] => (mode.as_str(), None),
        [mode, inflight] if inflight == "inflight" => (mode.as_str(), Some(())),
        _ => return Err(placed.invalid("least_time")),
    };
    let last_byte = match mode {
        "header" => false,
        "last_byte" => true,
        _ => return Err(placed.invalid("least_time")),
    };
    Ok(Balance::LeastTime {
        last_byte,
        inflight: rest.is_some(),
    })
}

fn parse_sticky(args: &[String], placed: &Placed) -> Result<Sticky, ConfigError> {
    let Some(kind) = args.first() else {
        return Err(placed.invalid("sticky"));
    };
    if kind == "learn" {
        return Err(placed.invalid("sticky learn ещё не принимаются"));
    }
    if kind == "route" {
        return parse_sticky_route(args, placed);
    }
    if kind != "cookie" {
        return Err(placed.invalid("sticky"));
    }
    let Some(name) = args.get(1) else {
        return Err(placed.invalid("sticky cookie: имя"));
    };
    if !cookie_token(name) {
        return Err(placed.invalid("sticky cookie: имя"));
    }
    let mut sticky = Sticky::Cookie {
        name: name.clone(),
        max_age: None,
        domain: None,
        path: None,
        httponly: false,
        secure: false,
        samesite: None,
    };
    let Sticky::Cookie {
        max_age,
        domain,
        path,
        httponly,
        secure,
        samesite,
        ..
    } = &mut sticky
    else {
        unreachable!("cookie branch");
    };
    for arg in &args[2..] {
        if arg == "httponly" {
            *httponly = true;
            continue;
        }
        if arg == "secure" {
            *secure = true;
            continue;
        }
        let Some((key, value)) = arg.split_once('=') else {
            return Err(placed.invalid(format!("sticky: {arg}")));
        };
        if value.is_empty() || value.bytes().any(bad_cookie_byte) {
            return Err(placed.invalid(format!("sticky: {key}")));
        }
        match key {
            "expires" => {
                let parsed = parse_time(value).map_err(|_| placed.invalid("sticky: expires"))?;
                let secs = parsed.as_secs();
                if secs == 0 || secs > 366 * 24 * 60 * 60 {
                    return Err(placed.invalid("sticky: expires"));
                }
                *max_age = Some(secs);
            }
            "domain" => *domain = Some(value.to_string()),
            "path" => *path = Some(value.to_string()),
            "samesite" => {
                *samesite = Some(match value {
                    "strict" => "Strict".to_string(),
                    "lax" => "Lax".to_string(),
                    "none" => "None".to_string(),
                    _ => return Err(placed.invalid("sticky: samesite")),
                });
            }
            _ => return Err(placed.invalid(format!("sticky: {key}"))),
        }
    }
    Ok(sticky)
}

fn parse_sticky_route(args: &[String], placed: &Placed) -> Result<Sticky, ConfigError> {
    if args.len() != 2 {
        return Err(placed.invalid("sticky route"));
    }
    let variable = args[1].as_str();
    let key = match variable {
        "$request_uri" => RouteKey::RequestUri,
        "$uri" => RouteKey::Uri,
        "$remote_addr" => RouteKey::RemoteAddr,
        other if other.starts_with("$arg_") || other.starts_with("$cookie_") => {
            let name = if let Some(name) = other.strip_prefix("$arg_") {
                name
            } else {
                other.strip_prefix("$cookie_").unwrap_or("")
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(placed.invalid("sticky route"));
            }
            if other.starts_with("$arg_") {
                RouteKey::Arg(name.to_string())
            } else {
                RouteKey::Cookie(name.to_string())
            }
        }
        other if other.starts_with('$') => {
            return Err(placed.invalid("sticky route: эта переменная ещё не принимается"));
        }
        _ => return Err(placed.invalid("sticky route")),
    };
    Ok(Sticky::Route(key))
}

fn cookie_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
}

fn bad_cookie_byte(byte: u8) -> bool {
    byte == b'\r' || byte == b'\n' || byte == b';' || byte == b' ' || byte == 0
}

struct PeerSpec {
    address: String,
    weight: u32,
    max_fails: u32,
    fail_timeout: Duration,
    backup: bool,
    down: bool,
    route: Option<String>,
    resolve: bool,
    service: Option<String>,
    placed: Placed,
}

fn parse_peer(args: &[String], placed: &Placed) -> Result<PeerSpec, ConfigError> {
    let Some(address) = args.first() else {
        return Err(placed.invalid("server без адреса"));
    };
    let mut weight = 1u32;
    let mut max_fails = 1u32;
    let mut fail_timeout = Duration::from_secs(10);
    let mut backup = false;
    let mut down = false;
    let mut route = None;
    let mut resolve = false;
    let mut service = None;
    for arg in &args[1..] {
        if arg == "backup" {
            backup = true;
            continue;
        }
        if arg == "down" {
            down = true;
            continue;
        }
        if arg == "resolve" {
            resolve = true;
            continue;
        }
        let Some((key, value)) = arg.split_once('=') else {
            return Err(placed.invalid(format!("server: {arg}")));
        };
        match key {
            "weight" => {
                weight = value
                    .parse()
                    .map_err(|_| placed.invalid("server: weight"))?;
                if weight == 0 || weight > 10_000 {
                    return Err(placed.invalid("server: weight"));
                }
            }
            "max_fails" => {
                max_fails = value
                    .parse()
                    .map_err(|_| placed.invalid("server: max_fails"))?;
            }
            "fail_timeout" => {
                let parsed =
                    parse_time(value).map_err(|_| placed.invalid("server: fail_timeout"))?;
                // nginx `ngx_conf_set_msec_slot`: допускает 0 и доли секунды
                // (`250ms`), в отличие от обычных таймаутов >=1s.
                if parsed > Duration::from_secs(365 * 24 * 60 * 60) {
                    return Err(placed.invalid("fail_timeout: время больше 365 дней"));
                }
                fail_timeout = parsed;
            }
            "route" => {
                if !cookie_token(value) {
                    return Err(placed.invalid("server: route"));
                }
                route = Some(value.to_string());
            }
            "service" => {
                if service.is_some() {
                    return Err(placed.invalid("server: service повторяется"));
                }
                if value.is_empty() {
                    return Err(placed.invalid("server: service пуст"));
                }
                service = Some(value.to_string());
            }
            _ => return Err(placed.invalid(format!("server: {key}"))),
        }
    }
    Ok(PeerSpec {
        address: address.clone(),
        weight,
        max_fails,
        fail_timeout,
        backup,
        down,
        route,
        resolve,
        service,
        placed: placed.clone(),
    })
}

fn parse_proxy_pass(args: &[String], placed: &Placed) -> Result<ParsedPass, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid("переменные в proxy_pass ещё не принимаются"));
    }
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(placed.invalid("proxy_pass: http:// или https://адрес"));
    };
    if rest.is_empty() || rest.contains('@') {
        return Err(placed.invalid("proxy_pass: адрес"));
    }
    let (authority, uri) = match rest.split_once('/') {
        Some((authority, path)) => (authority, Some(format!("/{path}"))),
        None => (rest, None),
    };
    if let Some(uri) = &uri {
        if uri.contains('?') || uri.contains('\\') || uri.bytes().any(|byte| byte == 0) {
            return Err(placed.invalid("proxy_pass: путь"));
        }
        if uri.split('/').any(|part| part == "..") {
            return Err(placed.invalid("proxy_pass: путь"));
        }
    }
    let default_port = if tls { 443 } else { 80 };
    let target = if let Ok(addr) = socket_with_port(authority, default_port) {
        PassTarget::Addr(addr)
    } else if let Some((host, port)) = hostname_with_port(authority) {
        match port {
            // A bare name may refer to an upstream group defined in `http`.
            // When no such group exists it is a hostname on the scheme's
            // default port (resolved at load time or through `resolver`).
            None => PassTarget::Name(host),
            Some(port) => PassTarget::Host { host, port },
        }
    } else {
        return Err(placed.invalid("proxy_pass: адрес или upstream"));
    };
    let tls_host = match &target {
        PassTarget::Addr(_) => authority_host(authority),
        PassTarget::Name(name) => name.clone(),
        PassTarget::Host { host, .. } => host.clone(),
    };
    let host_label = match &target {
        PassTarget::Addr(addr) => {
            let host = authority_host(authority);
            let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host}]")
            } else {
                host
            };
            if addr.port() == default_port {
                host
            } else {
                format!("{host}:{}", addr.port())
            }
        }
        PassTarget::Name(name) => name.clone(),
        PassTarget::Host { host, port } => {
            if *port == default_port {
                host.clone()
            } else {
                format!("{host}:{port}")
            }
        }
    };
    Ok(ParsedPass {
        target,
        uri,
        tls,
        tls_host,
        host_label,
        raw,
    })
}

/// Хост из authority без порта и квадратных скобок IPv6 (логическое имя).
fn authority_host(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return addr.ip().to_string();
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => host.to_string(),
        _ => authority.to_string(),
    }
}

fn upstream_name(text: &str) -> bool {
    !text.is_empty()
        && !text.contains(':')
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
}

fn socket_from_host(text: &str) -> Result<SocketAddr, ()> {
    socket_with_port(text, 80)
}

fn socket_with_port(text: &str, default_port: u16) -> Result<SocketAddr, ()> {
    if let Ok(addr) = numeric_socket_with_port(text, default_port) {
        return Ok(addr);
    }
    // Legacy literal behaviour for the bare name `localhost`: without an
    // explicit `resolve` it is a static loopback address, not a hostname.
    let (host, port) = if let Some((host, port)) = text.rsplit_once(':') {
        (host, port.parse::<u16>().map_err(|_| ())?)
    } else {
        (text, default_port)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    Err(())
}

/// Strict numeric `ip:port` / `[ipv6]:port` parser (no `localhost` special
/// case) used to decide whether `server ... resolve` refers to a DNS name.
fn numeric_socket_with_port(text: &str, default_port: u16) -> Result<SocketAddr, ()> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(host) = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let ip: IpAddr = host.parse().map_err(|_| ())?;
        return Ok(SocketAddr::new(ip, default_port));
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(())
}

const RESOLVER_MAX_TIME_SECS: u64 = 365 * 24 * 60 * 60;

/// `resolver off;` disables an inherited resolver (nginx 1.27.3+).
fn resolver_is_off(args: &[String]) -> bool {
    args.len() == 1 && args[0] == "off"
}

fn parse_resolver(args: &[String], placed: &Placed) -> Result<ResolverSpec, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("resolver: требуется адрес DNS-сервера"));
    }
    let mut nameservers = Vec::new();
    let mut ipv6 = true;
    let mut ipv4 = true;
    let mut valid = None;
    let mut seen_valid = false;
    let mut seen_ipv6 = false;
    let mut seen_ipv4 = false;
    for arg in args {
        if let Some((key, value)) = arg.split_once('=') {
            match key {
                "valid" => {
                    if seen_valid {
                        return Err(placed.invalid("resolver: valid= уже задан"));
                    }
                    seen_valid = true;
                    let parsed = parse_time(value)
                        .map_err(|_| placed.invalid(format!("resolver: valid= ({value})")))?;
                    if parsed > Duration::from_secs(RESOLVER_MAX_TIME_SECS) {
                        return Err(placed.invalid("resolver: valid= больше 365 дней"));
                    }
                    valid = Some(parsed);
                }
                "ipv6" => {
                    if seen_ipv6 {
                        return Err(placed.invalid("resolver: ipv6= уже задан"));
                    }
                    seen_ipv6 = true;
                    ipv6 = match value {
                        "on" => true,
                        "off" => false,
                        _ => return Err(placed.invalid(format!("resolver: ipv6={value}"))),
                    };
                }
                "ipv4" => {
                    if seen_ipv4 {
                        return Err(placed.invalid("resolver: ipv4= уже задан"));
                    }
                    seen_ipv4 = true;
                    ipv4 = match value {
                        "on" => true,
                        "off" => false,
                        _ => return Err(placed.invalid(format!("resolver: ipv4={value}"))),
                    };
                }
                "status_zone" => {
                    return Err(placed.invalid("resolver: status_zone не поддерживается"));
                }
                _ => {
                    return Err(placed.invalid(format!("resolver: неизвестный параметр ({key})")));
                }
            }
            continue;
        }
        match parse_nameserver(arg) {
            Ok(addr) => nameservers.push(addr),
            Err(()) => {
                return Err(placed.invalid(format!("resolver: адрес DNS-сервера ({arg})")));
            }
        }
    }
    if nameservers.is_empty() {
        return Err(placed.invalid("resolver: требуется хотя бы один адрес DNS-сервера"));
    }
    if !ipv4 && !ipv6 {
        return Err(placed.invalid("resolver: ipv4=off и ipv6=off одновременно не поддерживаются"));
    }
    Ok(ResolverSpec {
        nameservers,
        ipv6,
        ipv4,
        valid,
    })
}

fn parse_resolver_timeout(args: &[String], placed: &Placed) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value = parse_time(&text)
        .map_err(|_| placed.invalid(format!("resolver_timeout: не время ({text})")))?;
    if value.is_zero() {
        return Err(placed.invalid("resolver_timeout: должен быть больше 0"));
    }
    if value > Duration::from_secs(RESOLVER_MAX_TIME_SECS) {
        return Err(placed.invalid("resolver_timeout: больше 365 дней"));
    }
    Ok(value)
}

/// A `resolver` nameserver: `ip`, `ip:port`, `[ipv6]`, `[ipv6]:port` or a bare
/// IPv6 address. The default port is 53. Hostnames are not accepted, like
/// nginx's resolver directive.
fn parse_nameserver(text: &str) -> Result<SocketAddr, ()> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return if addr.port() == 0 { Err(()) } else { Ok(addr) };
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(rest) = text.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let ip: IpAddr = host.parse().map_err(|_| ())?;
            let port = if tail.is_empty() {
                53
            } else {
                let port = tail.strip_prefix(':').ok_or(())?;
                let port: u16 = port.parse().map_err(|_| ())?;
                if port == 0 {
                    return Err(());
                }
                port
            };
            return Ok(SocketAddr::new(ip, port));
        }
    }
    Err(())
}

/// ASCII hostname accepted by the literal `proxy_pass`/upstream parser. Names
/// are passed to the DNS core (which normalizes case and the trailing dot).
fn valid_dns_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

/// Split a literal `host`/`host:port` authority. Returns the hostname and the
/// optional explicit port. IPv6 literals and numeric IPv4 addresses are handled
/// by [`socket_with_port`] before this helper is consulted.
fn hostname_with_port(text: &str) -> Option<(String, Option<u16>)> {
    if text.is_empty() || text.starts_with('[') {
        return None;
    }
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty() {
                return None;
            }
            let port: u16 = port.parse().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        None => (text, None),
    };
    if !valid_dns_host(host) {
        return None;
    }
    Some((host.to_string(), port))
}

/// Startup OS lookup with a fallback for absolute FQDNs. nginx accepts a
/// trailing dot, but some `getaddrinfo` setups (notably minimal container
/// `/etc/hosts` files without a `localhost.` alias) reject the dotted form
/// even though the same name without the root dot resolves. Retry the name
/// without exactly one trailing dot only when the verbatim lookup fails or
/// returns no addresses; malformed `name..` and the root `.` are untouched.
/// If the fallback also fails, keep the error from the original lookup.
fn os_resolve_host_with<F>(host: &str, mut lookup: F) -> std::io::Result<Vec<SocketAddr>>
where
    F: FnMut(&str) -> std::io::Result<Vec<SocketAddr>>,
{
    let first = lookup(host);
    if matches!(&first, Ok(addrs) if !addrs.is_empty()) {
        return first;
    }
    let Some(stripped) = host
        .strip_suffix('.')
        .filter(|name| !name.is_empty() && !name.ends_with('.'))
    else {
        return first;
    };
    match lookup(stripped) {
        Ok(addrs) if !addrs.is_empty() => Ok(addrs),
        _ => first,
    }
}

/// Startup system resolution of a hostname: collect every A/AAAA address,
/// IPv4 first (stable) for deterministic round-robin, and deduplicate.
fn os_resolve_host(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    os_resolve_host_with(host, |name| {
        let mut addrs: Vec<SocketAddr> = (name, port).to_socket_addrs()?.collect();
        addrs.sort_by_key(|addr| addr.is_ipv6());
        addrs.dedup();
        Ok(addrs)
    })
}

/// Действующий набор `proxy_redirect` для location.
///
/// Как в nginx (`ngx_http_proxy_merge_loc_conf`): без единой директивы во
/// всей цепочке контекстов действует неявный `default` от `proxy_pass`;
/// явные правила уровня заменяют унаследованный набор целиком; `off`
/// (пустой список) отключает и неявный `default`.
fn redirect_rules(
    kind: &LocationKind,
    pass_raw: &str,
    has_uri: bool,
    draft: &ProxyDraft,
) -> Vec<crate::proxy::RewriteRule> {
    let default = || {
        let (pattern, replacement) = if has_uri {
            let location = match kind {
                LocationKind::Prefix { path, .. } => path.as_str(),
                LocationKind::Exact(path) => path.as_str(),
                LocationKind::Regex { .. } => "",
            };
            (pass_raw.to_string(), location.to_string())
        } else {
            (format!("{pass_raw}/"), "/".to_string())
        };
        crate::proxy::RewriteRule::Text {
            pattern: vars::Template::literal(pattern),
            replacement: vars::Template::literal(replacement),
        }
    };
    match &draft.redirects {
        None => vec![default()],
        Some(items) => items
            .iter()
            .map(|item| match item {
                crate::proxy::ProxyRedirect::Default => default(),
                crate::proxy::ProxyRedirect::Rule(rule) => rule.clone(),
            })
            .collect(),
    }
}

/// A literal hostname target. Without a `resolver` the system resolver is
/// consulted once at configuration time and every returned A/AAAA address is
/// kept (IPv4 first). With a `resolver` no OS lookup is made: the async DNS
/// core resolves the name per request and caches it for the DNS TTL.
fn build_host_target(
    host: String,
    port: u16,
    resolver: Option<&Arc<crate::dns::Resolver>>,
) -> Result<Target, ConfigError> {
    let static_addrs = if resolver.is_some() {
        Vec::new()
    } else {
        let addrs = os_resolve_host(&host, port)
            .map_err(|err| ConfigError::Invalid(format!("не удалось разрешить {host}: {err}")))?;
        if addrs.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "имя {host} не разрешается в адрес"
            )));
        }
        addrs
    };
    Ok(Target::Host(HostTarget::new(host, port, static_addrs)))
}

fn build_proxy(
    kind: &LocationKind,
    pass: ParsedPass,
    draft: &ProxyDraft,
    upstreams: &BTreeMap<String, Arc<Group>>,
    caches: &BTreeMap<String, Arc<CacheZone>>,
) -> Result<Proxy, ConfigError> {
    if matches!(kind, LocationKind::Regex { .. }) && pass.uri.is_some() {
        return Err(ConfigError::Invalid(
            "proxy_pass с путём в регулярном location не задаётся".into(),
        ));
    }
    let ParsedPass {
        target: pass_target,
        uri,
        tls,
        tls_host,
        host_label,
        raw: pass_raw,
    } = pass;
    let redirects = redirect_rules(kind, &pass_raw, uri.is_some(), draft);
    let default_port = if tls { 443 } else { 80 };
    let target = match pass_target {
        PassTarget::Addr(addr) => Target::Addr(addr),
        PassTarget::Name(ref name) => {
            if let Some(group) = upstreams.get(name.as_str()) {
                Target::Group(group.clone())
            } else if valid_dns_host(name) {
                // nginx treats a bare proxy_pass name without an upstream
                // group as a hostname on the scheme's default port.
                build_host_target(name.clone(), default_port, draft.resolver.as_ref())?
            } else {
                return Err(ConfigError::Invalid(format!("нет upstream {name}")));
            }
        }
        PassTarget::Host { ref host, port } => {
            build_host_target(host.clone(), port, draft.resolver.as_ref())?
        }
    };
    let seconds = Duration::from_secs(60);
    let cache = if draft.cache_off {
        None
    } else if let Some(name) = &draft.cache_zone {
        Some(
            caches
                .get(name)
                .cloned()
                .ok_or_else(|| ConfigError::Invalid(format!("нет zone {name}")))?,
        )
    } else {
        None
    };
    if draft.ssl_certificate.is_some() != draft.ssl_certificate_key.is_some() {
        return Err(ConfigError::Invalid(
            "proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе".into(),
        ));
    }
    let tls_profile = if tls {
        let verify = draft.ssl_verify.unwrap_or(true);
        if !verify && draft.ssl_trusted_certificate.is_some() {
            return Err(ConfigError::Invalid(
                "proxy_ssl_trusted_certificate несовместим с proxy_ssl_verify off".into(),
            ));
        }
        let (tls12, tls13) = draft.ssl_protocols.unwrap_or((true, true));
        let effective_name = draft.ssl_name.clone().unwrap_or_else(|| tls_host.clone());
        let profile = crate::tls::build_client_profile(crate::tls::ClientTlsRequest {
            name: effective_name,
            server_name: draft.ssl_server_name.unwrap_or(false),
            verify,
            trusted: draft.ssl_trusted_certificate.clone(),
            tls12,
            tls13,
            client_cert: draft.ssl_certificate.clone(),
            client_key: draft.ssl_certificate_key.clone(),
            session_reuse: draft.ssl_session_reuse.unwrap_or(true),
            ciphers: None,
            crl: None,
            http2: false,
            alpn: None,
            owner: crate::tls::TlsClientOwner::Proxy,
        })
        .map_err(ConfigError::Invalid)?;
        Some(Arc::new(profile))
    } else {
        None
    };
    let mirror = draft.mirror.clone().map(|uri| MirrorTo {
        uri,
        pass_body: draft.mirror_body.unwrap_or(true),
    });
    // nginx `ngx_http_proxy_merge_loc_conf`: значения по умолчанию и проверки
    // buffer_size / bufs / busy_buffers_size / temp_file_write_size /
    // max_temp_file_size. Ошибки не зависят от proxy_buffering on|off.
    let defaults = crate::proxy::ProxyBuffers::default();
    let buffer_size = draft.buffer_size.unwrap_or(defaults.buffer_size);
    let buffers_count = draft.buffers_count.unwrap_or(defaults.buffers);
    let buffers_size = draft.buffers_size.unwrap_or(defaults.buffer_size);
    if buffers_count < 2 {
        return Err(ConfigError::Invalid(
            "there must be at least 2 \"proxy_buffers\"".into(),
        ));
    }
    // Как в nginx: размер «буфера» для проверок — максимум из
    // proxy_buffer_size и размера одного proxy_buffers.
    let size = buffer_size.max(buffers_size);
    let busy_buffers_size = draft
        .busy_buffers_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if busy_buffers_size < size {
        return Err(ConfigError::Invalid(
            "\"proxy_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"".into(),
        ));
    }
    if busy_buffers_size > buffers_count.saturating_sub(1).saturating_mul(buffers_size) {
        return Err(ConfigError::Invalid(
            "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer".into(),
        ));
    }
    let temp_file_write_size = draft
        .temp_file_write_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if temp_file_write_size < size {
        return Err(ConfigError::Invalid(
            "\"proxy_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"".into(),
        ));
    }
    let max_temp_file_size = draft
        .max_temp_file_size
        .unwrap_or(defaults.max_temp_file_size);
    if max_temp_file_size != 0 && max_temp_file_size < size as u64 {
        return Err(ConfigError::Invalid(
            "\"proxy_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"".into(),
        ));
    }
    let (temp_path, temp_levels) = draft
        .temp_path
        .clone()
        .unwrap_or_else(|| (defaults.temp_path.clone(), defaults.temp_levels.clone()));
    // use_temp_path=on: кэш кладёт свои временные файлы записи в тот же
    // temp-каталог, что и буферизация upstream-а.
    if let Some(cache) = &cache {
        cache.set_temp_dir(temp_path.clone(), temp_levels.clone());
    }
    // ngx_http_upstream_hide_headers_hash: дефолтный nginx hide-список минус
    // proxy_pass_header, затем явные proxy_hide_header (явный hide сильнее).
    let mut hide: Vec<String> = crate::proxy::DEFAULT_HIDE_HEADERS
        .iter()
        .filter(|field| {
            !draft
                .pass_headers
                .iter()
                .any(|passed| passed.eq_ignore_ascii_case(field))
        })
        .map(|field| (*field).to_string())
        .collect();
    for field in &draft.hide {
        if !hide.iter().any(|hidden| hidden.eq_ignore_ascii_case(field)) {
            hide.push(field.clone());
        }
    }
    Ok(Proxy {
        target,
        resolver: draft.resolver.clone(),
        tls: tls_profile,
        uri,
        headers: draft.headers.clone(),
        headers_custom: !draft.headers.is_empty(),
        hide,
        method: draft.method.clone(),
        set_body: draft.set_body.clone(),
        pass_request_headers: draft.pass_request_headers.unwrap_or(true),
        pass_request_body: draft.pass_request_body.unwrap_or(true),
        pass_trailers: draft.pass_trailers.unwrap_or(false),
        ignore_headers: draft.ignore_headers,
        redirects,
        cookie_domains: draft.cookie_domains.clone().unwrap_or_default(),
        cookie_paths: draft.cookie_paths.clone().unwrap_or_default(),
        cookie_flags: draft.cookie_flags.clone().unwrap_or_default(),
        connect_timeout: draft.connect.unwrap_or(seconds),
        read_timeout: draft.read.unwrap_or(seconds),
        send_timeout: draft.send.unwrap_or(seconds),
        http_11: draft.http_11.unwrap_or(false),
        next_error: draft.next_error,
        next_timeout: draft.next_timeout,
        next_invalid_header: draft.next_invalid_header,
        next_non_idempotent: draft.next_non_idempotent,
        next_status: draft.next_status.clone(),
        intercept_errors: draft.intercept_errors.unwrap_or(false),
        ignore_client_abort: draft.ignore_client_abort.unwrap_or(false),
        next_upstream_timeout: draft.next_upstream_timeout.unwrap_or(Duration::ZERO),
        next_upstream_tries: draft.next_upstream_tries.unwrap_or(0),
        limit_rate: draft.limit_rate.unwrap_or(0),
        force_ranges: draft.force_ranges.unwrap_or(false),
        bind: draft.bind.clone().flatten(),
        bind_transparent: draft.bind.as_ref().and_then(|item| item.as_ref()).is_some()
            && draft.bind_transparent,
        socket_keepalive: draft.socket_keepalive.unwrap_or(false),
        host_label,
        cache,
        cache_key: draft
            .cache_key
            .clone()
            .unwrap_or_else(crate::proxy::default_cache_key),
        cache_valid: draft.cache_valid.clone(),
        cache_valid_explicit: draft.cache_valid_set,
        cache_methods: crate::proxy::cache_methods(&draft.cache_methods),
        cache_bypass: draft.cache_bypass.clone(),
        cache_no_cache: draft.cache_no_cache.clone(),
        cache_min_uses: draft.cache_min_uses.unwrap_or(1),
        cache_convert_head: draft.cache_convert_head.unwrap_or(true),
        cache_lock: draft.cache_lock.unwrap_or(false),
        cache_lock_timeout: draft.cache_lock_timeout.unwrap_or(Duration::from_secs(5)),
        cache_lock_age: draft.cache_lock_age.unwrap_or(Duration::from_secs(5)),
        cache_max_range_offset: draft.cache_max_range_offset,
        stale_error: draft.stale_error,
        stale_timeout: draft.stale_timeout,
        stale_invalid_header: draft.stale_invalid_header,
        stale_updating: draft.stale_updating,
        stale_http_500: draft.stale_http_500,
        stale_http_502: draft.stale_http_502,
        stale_http_503: draft.stale_http_503,
        stale_http_504: draft.stale_http_504,
        stale_http_403: draft.stale_http_403,
        stale_http_404: draft.stale_http_404,
        stale_http_429: draft.stale_http_429,
        cache_revalidate: draft.cache_revalidate.unwrap_or(false),
        cache_background_update: draft.cache_background_update.unwrap_or(false),
        mirror,
        buffers: crate::proxy::ProxyBuffers {
            buffering: draft.buffering.unwrap_or(true),
            request_buffering: draft.request_buffering.unwrap_or(true),
            buffer_size,
            buffers: buffers_count,
            buffer_unit_size: buffers_size,
            busy_buffers_size,
            max_temp_file_size,
            temp_file_write_size,
            temp_path,
            temp_levels,
        },
        stats: Arc::new(crate::proxy::ProxyStats::default()),
    })
}

#[derive(Clone)]
struct GrpcDraft {
    headers: Vec<SetHeader>,
    headers_local: bool,
    hide: Vec<String>,
    hide_local: bool,
    pass_headers: Vec<String>,
    pass_headers_local: bool,
    ignore_headers: u32,
    ignore_headers_local: bool,
    intercept_errors: Option<bool>,
    intercept_errors_local: bool,
    bind: Option<Option<crate::proxy::ProxyBind>>,
    bind_local: bool,
    socket_keepalive: Option<bool>,
    socket_keepalive_local: bool,
    connect: Option<Duration>,
    read: Option<Duration>,
    send: Option<Duration>,
    next_error: bool,
    next_timeout: bool,
    next_non_idempotent: bool,
    server_name: Option<bool>,
    ssl_name: Option<String>,
    ssl_name_template: Option<vars::Template>,
    ssl_verify: Option<bool>,
    protocols: Option<(bool, bool)>,
    protocols_local: bool,
    trusted: Option<PathBuf>,
    certificate: Option<PathBuf>,
    certificate_key: Option<PathBuf>,
    crl: Option<PathBuf>,
    ciphers: Option<crate::tls::CipherPolicy>,
    session_reuse: Option<bool>,
    /// `grpc_ssl_*`, уже заданные на этом уровне (duplicate error).
    ssl_seen: Vec<String>,
}

struct ParsedGrpc {
    target: PassTarget,
    tls: bool,
    /// Хост из `grpc_pass` — значение `grpc_ssl_name` по умолчанию, как в nginx.
    default_name: String,
}

fn fresh_grpc() -> GrpcDraft {
    GrpcDraft {
        headers: Vec::new(),
        headers_local: false,
        hide: Vec::new(),
        hide_local: false,
        pass_headers: Vec::new(),
        pass_headers_local: false,
        ignore_headers: 0,
        ignore_headers_local: false,
        intercept_errors: None,
        intercept_errors_local: false,
        bind: None,
        bind_local: false,
        socket_keepalive: None,
        socket_keepalive_local: false,
        connect: None,
        read: None,
        send: None,
        next_error: true,
        next_timeout: true,
        next_non_idempotent: false,
        server_name: None,
        ssl_name: None,
        ssl_name_template: None,
        ssl_verify: None,
        protocols: None,
        protocols_local: false,
        trusted: None,
        certificate: None,
        certificate_key: None,
        crl: None,
        ciphers: None,
        session_reuse: None,
        ssl_seen: Vec::new(),
    }
}

fn child_grpc(parent: &GrpcDraft) -> GrpcDraft {
    let mut draft = parent.clone();
    draft.headers_local = false;
    draft.hide_local = false;
    draft.pass_headers_local = false;
    draft.ignore_headers_local = false;
    draft.intercept_errors_local = false;
    draft.bind_local = false;
    draft.socket_keepalive_local = false;
    draft.ssl_seen.clear();
    draft.protocols_local = false;
    draft
}

fn is_grpc_directive(name: &str) -> bool {
    matches!(
        name,
        "grpc_set_header"
            | "grpc_hide_header"
            | "grpc_connect_timeout"
            | "grpc_read_timeout"
            | "grpc_send_timeout"
            | "grpc_next_upstream"
            | "grpc_ssl_server_name"
            | "grpc_ssl_name"
            | "grpc_ssl_protocols"
            | "grpc_ssl_trusted_certificate"
            | "grpc_ssl_verify"
            | "grpc_bind"
            | "grpc_intercept_errors"
            | "grpc_ignore_headers"
            | "grpc_pass_header"
            | "grpc_ssl_certificate"
            | "grpc_ssl_certificate_key"
            | "grpc_ssl_ciphers"
            | "grpc_ssl_crl"
            | "grpc_ssl_password_file"
            | "grpc_ssl_session_reuse"
            | "grpc_ssl_verify_depth"
            | "grpc_socket_keepalive"
            | "grpc_allow_upstream"
            | "grpc_bind_dynamic"
            | "grpc_request_dynamic"
            | "grpc_ssl_key_log"
    )
}

fn apply_grpc(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut GrpcDraft,
    base: &Path,
    known: &HashSet<String>,
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    match name {
        "grpc_set_header" => {
            if args.len() != 2 {
                return Err(placed.invalid("grpc_set_header: имя и значение"));
            }
            if !header_token(&args[0]) {
                return Err(placed.invalid("grpc_set_header: имя"));
            }
            let text = &args[1];
            if text
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(placed.invalid("grpc_set_header: перевод строки в значении"));
            }
            let (value, template) = match header_val(name, text, placed) {
                Ok(value) => (value, None),
                Err(legacy) => {
                    // Переменные сверх legacy-набора — полноценный шаблон,
                    // как у proxy_set_header; раскрывается в http.rs после
                    // access-фазы (`auth_request_set` уже виден).
                    if !text.contains('$') {
                        return Err(legacy);
                    }
                    let template = vars::parse_template(text, false, known)
                        .map_err(|message| placed.invalid(format!("grpc_set_header: {message}")))?;
                    (HeaderVal::Literal(String::new()), Some(template))
                }
            };
            if !draft.headers_local {
                draft.headers.clear();
                draft.headers_local = true;
            }
            draft.headers.push(SetHeader {
                name: args[0].clone(),
                value,
                template,
            });
        }
        "grpc_hide_header" => {
            let field = one_string(args, placed)?;
            if !header_token(&field) {
                return Err(placed.invalid("grpc_hide_header: имя"));
            }
            if !draft.hide_local {
                draft.hide.clear();
                draft.hide_local = true;
            }
            draft.hide.push(field.to_ascii_lowercase());
        }
        "grpc_pass_header" => {
            let field = one_string(args, placed)?;
            if !header_token(&field) {
                return Err(placed.invalid("grpc_pass_header: имя"));
            }
            if !draft.pass_headers_local {
                draft.pass_headers.clear();
                draft.pass_headers_local = true;
            }
            draft.pass_headers.push(field.to_ascii_lowercase());
        }
        "grpc_ignore_headers" => {
            if args.is_empty() {
                return Err(placed.invalid("grpc_ignore_headers: field ..."));
            }
            let mut mask = 0u32;
            for arg in args {
                // nginx grpc_ignore_headers использует тот же
                // ngx_http_upstream_ignore_headers_masks, что и proxy.
                let Some(bit) = crate::proxy::ignore_header_bit(arg) else {
                    return Err(placed.invalid(format!("grpc_ignore_headers: {arg}")));
                };
                mask |= bit;
            }
            if !draft.ignore_headers_local {
                draft.ignore_headers = 0;
                draft.ignore_headers_local = true;
            }
            draft.ignore_headers |= mask;
        }
        "grpc_intercept_errors" => {
            if draft.intercept_errors_local {
                return Err(placed.invalid("grpc_intercept_errors: директива уже задана"));
            }
            draft.intercept_errors = Some(on_off(args, placed, name)?);
            draft.intercept_errors_local = true;
        }
        "grpc_bind" => {
            if draft.bind_local {
                return Err(placed.invalid("grpc_bind: директива уже задана"));
            }
            if args.is_empty() {
                return Err(placed.invalid("grpc_bind: адрес или off"));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid("grpc_bind: off без параметров"));
                }
                draft.bind = Some(None);
            } else {
                if args.len() > 1 {
                    return Err(placed.invalid(format!(
                        "grpc_bind: параметр {} не поддерживается (transparent, notransparent, accept_filter, ipv6only, freebind не реализованы)",
                        args[1]
                    )));
                }
                draft.bind = Some(Some(parse_literal_bind("grpc_bind", &args[0], placed)?));
            }
            draft.bind_local = true;
        }
        "grpc_socket_keepalive" => {
            if draft.socket_keepalive_local {
                return Err(placed.invalid("grpc_socket_keepalive: директива уже задана"));
            }
            draft.socket_keepalive = Some(on_off(args, placed, name)?);
            draft.socket_keepalive_local = true;
        }
        "grpc_connect_timeout" => {
            draft.connect = Some(proxy_time(name, args, placed)?);
        }
        "grpc_read_timeout" => {
            draft.read = Some(proxy_time(name, args, placed)?);
        }
        "grpc_send_timeout" => {
            draft.send = Some(proxy_time(name, args, placed)?);
        }
        "grpc_next_upstream" => parse_grpc_next(args, placed, draft)?,
        "grpc_ssl_server_name" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            draft.server_name = Some(on_off(args, placed, name)?);
        }
        "grpc_ssl_name" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let value = one_string(args, placed)?;
            if value.contains('$') {
                let template = vars::parse_template(&value, false, known)
                    .map_err(|message| placed.invalid(format!("grpc_ssl_name: {message}")))?;
                draft.ssl_name = None;
                draft.ssl_name_template = Some(template);
            } else {
                if !crate::tls::valid_client_name(&value) {
                    return Err(placed
                        .invalid("grpc_ssl_name: только DNS-имя или IP без порта, схемы, пути"));
                }
                draft.ssl_name = Some(value);
                draft.ssl_name_template = None;
            }
        }
        "grpc_ssl_protocols" => {
            // ngx_conf_set_bitmask_slot: повторы на одном уровне OR-ятся,
            // первая локальная директива заменяет унаследованную маску.
            let (tls12, tls13) = parse_protocols(args, placed)?;
            if !draft.protocols_local {
                draft.protocols = Some((false, false));
                draft.protocols_local = true;
            }
            let current = draft.protocols.unwrap_or((false, false));
            draft.protocols = Some((current.0 || tls12, current.1 || tls13));
        }
        "grpc_ssl_trusted_certificate" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.trusted = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_verify" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let value = on_off(args, placed, name)?;
            draft.ssl_verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "grpc_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "grpc_ssl_certificate" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.certificate = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_certificate_key" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.certificate_key = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_crl" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.crl = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_ciphers" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let policy = parse_tls12_ciphers("grpc_ssl_ciphers", args, placed)?;
            for skipped in &policy.skipped_dhe {
                limits.warnings.insert(format!(
                    "grpc_ssl_ciphers: {skipped} не поддерживается (DHE отсутствует в ring) и пропущен"
                ));
            }
            draft.ciphers = Some(policy);
        }
        "grpc_ssl_session_reuse" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            draft.session_reuse = Some(on_off(args, placed, name)?);
        }
        "grpc_ssl_verify_depth" => {
            return Err(placed.invalid(
                "grpc_ssl_verify_depth не поддерживается: rustls не настраивает глубину проверки цепочки",
            ));
        }
        "grpc_ssl_password_file" => {
            return Err(placed.invalid(
                "grpc_ssl_password_file не поддерживается: зашифрованные ключи rustls/ring не читает",
            ));
        }
        "grpc_allow_upstream"
        | "grpc_bind_dynamic"
        | "grpc_request_dynamic"
        | "grpc_ssl_key_log" => {
            return Err(placed.invalid(format!("{name} ещё не принимается")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

fn parse_grpc_next(
    args: &[String],
    placed: &Placed,
    draft: &mut GrpcDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("grpc_next_upstream без аргументов"));
    }
    if args.iter().any(|arg| arg == "off") {
        if args.len() != 1 {
            return Err(placed.invalid("grpc_next_upstream: off отдельно"));
        }
        draft.next_error = false;
        draft.next_timeout = false;
        draft.next_non_idempotent = false;
        return Ok(());
    }
    draft.next_error = false;
    draft.next_timeout = false;
    draft.next_non_idempotent = false;
    for arg in args {
        match arg.as_str() {
            "error" => draft.next_error = true,
            "timeout" => draft.next_timeout = true,
            "non_idempotent" => draft.next_non_idempotent = true,
            _ => return Err(placed.invalid(format!("{arg} ещё не принимается"))),
        }
    }
    Ok(())
}

fn parse_grpc_pass(args: &[String], placed: &Placed) -> Result<ParsedGrpc, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid("переменные в grpc_pass ещё не принимается"));
    }
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("grpcs://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("grpc://") {
        (false, rest)
    } else {
        return Err(placed.invalid("grpc_pass: grpc://адрес"));
    };
    if rest.is_empty() || rest.contains(['/', '?', '@', ' ', '\\']) {
        return Err(placed.invalid("grpc_pass: адрес"));
    }
    let default_port = if tls { 443 } else { 80 };
    let default_name = if let Some(after) = rest.strip_prefix('[') {
        after.split(']').next().unwrap_or("").to_string()
    } else if rest.parse::<IpAddr>().is_ok() {
        rest.to_string()
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            host.to_string()
        } else {
            rest.to_string()
        }
    } else {
        rest.to_string()
    };
    let target = if let Ok(addr) = socket_with_port(rest, default_port) {
        PassTarget::Addr(addr)
    } else if upstream_name(rest) {
        PassTarget::Name(rest.to_string())
    } else {
        return Err(placed.invalid("grpc_pass: адрес или upstream"));
    };
    Ok(ParsedGrpc {
        target,
        tls,
        default_name,
    })
}

fn build_grpc(
    parsed: ParsedGrpc,
    draft: &GrpcDraft,
    upstreams: &BTreeMap<String, Arc<Group>>,
) -> Result<crate::grpc::Grpc, ConfigError> {
    let addrs = match parsed.target {
        PassTarget::Addr(addr) => vec![addr],
        PassTarget::Name(name) => {
            let group = upstreams
                .get(name.as_str())
                .cloned()
                .ok_or_else(|| ConfigError::Invalid(format!("нет upstream {name}")))?;
            group.live_addrs()
        }
        PassTarget::Host { .. } => {
            return Err(ConfigError::Invalid(
                "grpc_pass: имя хоста пока не поддерживается".into(),
            ));
        }
    };
    let (tls12, tls13) = draft.protocols.unwrap_or((true, true));
    let seconds = Duration::from_secs(60);
    if parsed.tls {
        if draft.certificate.is_some() != draft.certificate_key.is_some() {
            return Err(ConfigError::Invalid(
                "grpc_ssl_certificate и grpc_ssl_certificate_key задаются только вместе".into(),
            ));
        }
        let verify = draft.ssl_verify.unwrap_or(true);
        if !verify && draft.trusted.is_some() {
            return Err(ConfigError::Invalid(
                "grpc_ssl_trusted_certificate несовместим с grpc_ssl_verify off".into(),
            ));
        }
        if !verify && draft.crl.is_some() {
            return Err(ConfigError::Invalid(
                "grpc_ssl_crl несовместим с grpc_ssl_verify off".into(),
            ));
        }
    }
    // ngx_http_upstream_hide_headers_hash: дефолтный grpc-список плюс явные
    // grpc_hide_header, после чего grpc_pass_header убирает имя из итогового
    // хеша (в nginx pass сильнее hide, в том числе для явного hide).
    let mut hide: Vec<String> = crate::grpc::DEFAULT_HIDE_HEADERS
        .iter()
        .map(|field| (*field).to_string())
        .collect();
    for field in &draft.hide {
        if !hide.iter().any(|hidden| hidden.eq_ignore_ascii_case(field)) {
            hide.push(field.clone());
        }
    }
    if !draft.pass_headers.is_empty() {
        hide.retain(|field| {
            !draft
                .pass_headers
                .iter()
                .any(|passed| passed.eq_ignore_ascii_case(field))
        });
    }
    crate::grpc::open(crate::grpc::Spec {
        addrs,
        tls: parsed.tls,
        trusted: draft.trusted.clone(),
        tls12,
        tls13,
        server_name: draft.server_name.unwrap_or(false),
        name: draft.ssl_name.clone(),
        default_name: Some(parsed.default_name),
        name_template: draft.ssl_name_template.clone(),
        verify: draft.ssl_verify,
        client_cert: draft.certificate.clone(),
        client_key: draft.certificate_key.clone(),
        crl: draft.crl.clone(),
        ciphers: draft.ciphers.clone(),
        session_reuse: draft.session_reuse,
        headers: draft.headers.clone(),
        hide,
        ignore_headers: draft.ignore_headers,
        intercept_errors: draft.intercept_errors.unwrap_or(false),
        bind: draft.bind.flatten(),
        socket_keepalive: draft.socket_keepalive.unwrap_or(false),
        connect_timeout: draft.connect.unwrap_or(seconds),
        read_timeout: draft.read.unwrap_or(seconds),
        send_timeout: draft.send.unwrap_or(seconds),
        next_error: draft.next_error,
        next_timeout: draft.next_timeout,
        next_non_idempotent: draft.next_non_idempotent,
    })
    .map_err(ConfigError::Invalid)
}

#[derive(Clone)]
struct ProtoDraft {
    /// `(имя, значение, if_not_empty)`.
    params: Vec<(String, vars::Template, bool)>,
    hide: Vec<String>,
    connect: Option<Duration>,
    read: Option<Duration>,
    send: Option<Duration>,
    next_error: bool,
    next_timeout: bool,
    next_non_idempotent: bool,
    /// `*_next_upstream invalid_header` for FastCGI/SCGI/uWSGI (nginx
    /// `NGX_HTTP_UPSTREAM_FT_INVALID_HEADER`); memcached rejects the token and
    /// uses `invalid_response`.
    next_invalid_header: bool,
    intercept_errors: Option<bool>,
    intercept_errors_local: bool,
    next_upstream_timeout: Option<Duration>,
    next_upstream_timeout_local: bool,
    next_upstream_tries: Option<u32>,
    next_upstream_tries_local: bool,
    pass_request_headers: Option<bool>,
    pass_request_headers_local: bool,
    pass_request_body: Option<bool>,
    pass_request_body_local: bool,
    key: Option<vars::Template>,
    index: Option<String>,
    split: Option<regex::Regex>,
    index_local: bool,
    split_local: bool,
    keep_conn: Option<bool>,
    keep_conn_local: bool,
    /// `fastcgi_buffering on|off` (nginx default on). `None` inherits the
    /// value from the enclosing http/server/location context.
    buffering: Option<bool>,
    buffering_local: bool,
    /// `*_request_buffering on|off` (nginx default on). `None` inherits.
    request_buffering: Option<bool>,
    request_buffering_local: bool,
    /// `*_ignore_headers`: bit mask. The first directive of a level replaces
    /// the inherited mask; later directives on the same level OR more bits.
    ignore_headers: u32,
    ignore_headers_local: bool,
    /// `uwsgi_modifier1` / `uwsgi_modifier2` (0..=255, default 0).
    modifier1: Option<u8>,
    modifier1_local: bool,
    modifier2: Option<u8>,
    modifier2_local: bool,
    /// `memcached_gzip_flag`: test this bit in the VALUE flags (default 0 =
    /// disabled). Only meaningful for the memcached family.
    gzip_flag: Option<u32>,
    gzip_flag_local: bool,
    /// `memcached_bind`: `None` inherits, `Some(None)` is `off`, and
    /// `Some(Some(..))` is a static local endpoint.
    bind: Option<Option<crate::proxy::ProxyBind>>,
    bind_local: bool,
    /// `memcached_socket_keepalive` (nginx default off).
    socket_keepalive: Option<bool>,
    socket_keepalive_local: bool,
    /// Extra `memcached_next_upstream` bitmask values (nginx open source).
    next_invalid_response: bool,
    next_not_found: bool,
    /// A `*_next_upstream` directive was already seen at this context level.
    /// The nginx bitmask setter ORs repeated occurrences at one level and
    /// only replaces the inherited value on the first local occurrence.
    next_upstream_local: bool,
    /// `off` was selected locally; nginx merges it to a disabled bitmask.
    next_off: bool,
    /// `*_cache zone|off` для FastCGI, SCGI и uWSGI. `None` наследует; `Some(None)` — `off`.
    cache_zone: Option<Option<String>>,
    cache_local: bool,
    cache_key: Option<vars::Template>,
    cache_key_local: bool,
    cache_valid: Vec<CacheTime>,
    cache_valid_local: bool,
    cache_methods: Option<Vec<String>>,
    cache_methods_local: bool,
    /// `*_cache_lock on|off` для FastCGI, SCGI и uWSGI. `None` наследует.
    cache_lock: Option<bool>,
    cache_lock_local: bool,
    cache_lock_timeout: Option<Duration>,
    cache_lock_timeout_local: bool,
    cache_lock_age: Option<Duration>,
    cache_lock_age_local: bool,
    /// `*_cache_use_stale` terms for FastCGI, SCGI and uWSGI. First directive
    /// of a level replaces the inherited set; later directives on the same
    /// level accumulate.
    cache_stale_error: bool,
    cache_stale_timeout: bool,
    cache_stale_invalid_header: bool,
    cache_stale_updating: bool,
    cache_stale_http_500: bool,
    cache_stale_http_502: bool,
    cache_stale_http_503: bool,
    cache_stale_http_504: bool,
    cache_stale_http_403: bool,
    cache_stale_http_404: bool,
    cache_stale_http_429: bool,
    cache_stale_local: bool,
    /// `*_cache_use_stale off` on this level: clears the set even if
    /// other terms are present, and later directives of this level cannot
    /// turn terms back on.
    cache_stale_off_local: bool,
    /// `*_cache_bypass`: условия отказа от чтения из кэша. Первая
    /// директива уровня заменяет унаследованный список, следующие копятся.
    cache_bypass: Vec<vars::Template>,
    bypass_here: bool,
    /// `*_no_cache`: условия отказа от сохранения ответа в кэш.
    cache_no_cache: Vec<vars::Template>,
    no_cache_here: bool,
    /// `*_cache_min_uses`. `None` наследует; по умолчанию 1.
    cache_min_uses: Option<u64>,
    min_uses_here: bool,
    /// `*_cache_revalidate on|off`. `None` наследует; по умолчанию off.
    cache_revalidate: Option<bool>,
    revalidate_here: bool,
    /// `*_cache_background_update on|off`. `None` наследует; по умолчанию off.
    cache_background_update: Option<bool>,
    background_update_here: bool,
    /// `*_buffer_size` for FastCGI, SCGI and uWSGI. `None` inherits; unset
    /// keeps the historical 64 KiB header cap.
    buffer_size: Option<usize>,
    buffer_size_local: bool,
    /// `*_buffers number size`. `None` inherits; unset keeps the historical
    /// 8 MiB buffered body cap.
    buffers_count: Option<usize>,
    buffers_size: Option<usize>,
    buffers_local: bool,
    /// `*_busy_buffers_size`. `None` inherits; merge fills a default.
    busy_buffers_size: Option<usize>,
    busy_buffers_size_local: bool,
    /// `*_max_temp_file_size`. `None` inherits; unset default 1024m. `0`
    /// disables response temp files.
    max_temp_file_size: Option<u64>,
    max_temp_file_size_local: bool,
    /// `*_temp_file_write_size`. `None` inherits; merge fills a default.
    temp_file_write_size: Option<usize>,
    temp_file_write_size_local: bool,
    /// `*_temp_path path [level...]`. `None` inherits; unset uses the family
    /// default directory and levels `[1, 2]`.
    temp_path: Option<(PathBuf, Vec<usize>)>,
    temp_path_local: bool,
    /// `*_socket_rcvbuf`. `None` inherits; unset default 0 leaves the OS
    /// receive buffer. `0` cancels an inherited non-zero value.
    socket_rcvbuf: Option<usize>,
    socket_rcvbuf_local: bool,
    /// `*_socket_sndbuf`. `None` inherits; unset default 0 leaves the OS
    /// send buffer. `0` cancels an inherited non-zero value.
    socket_sndbuf: Option<usize>,
    socket_sndbuf_local: bool,
    /// `*_send_lowat`. `None` inherits; unset default 0. Parsed on every
    /// platform; Linux, Solaris and Windows ignore a non-zero value at runtime.
    send_lowat: Option<usize>,
    send_lowat_local: bool,
}

#[derive(Clone)]
struct AppsDraft {
    fastcgi: ProtoDraft,
    scgi: ProtoDraft,
    uwsgi: ProtoDraft,
    memcached: ProtoDraft,
}

struct ParsedApp {
    directive: &'static str,
    kind: crate::apps::Kind,
    target: AppTarget,
}

enum AppTarget {
    Addr(SocketAddr),
    Name(String),
    Host { host: String, port: u16 },
    Unix(PathBuf),
}

fn fresh_proto() -> ProtoDraft {
    ProtoDraft {
        params: Vec::new(),
        hide: Vec::new(),
        connect: None,
        read: None,
        send: None,
        next_error: true,
        next_timeout: true,
        next_non_idempotent: false,
        next_invalid_header: false,
        intercept_errors: None,
        intercept_errors_local: false,
        next_upstream_timeout: None,
        next_upstream_timeout_local: false,
        next_upstream_tries: None,
        next_upstream_tries_local: false,
        pass_request_headers: None,
        pass_request_headers_local: false,
        pass_request_body: None,
        pass_request_body_local: false,
        key: None,
        index: None,
        split: None,
        index_local: false,
        split_local: false,
        keep_conn: None,
        keep_conn_local: false,
        buffering: None,
        buffering_local: false,
        request_buffering: None,
        request_buffering_local: false,
        ignore_headers: 0,
        ignore_headers_local: false,
        modifier1: None,
        modifier1_local: false,
        modifier2: None,
        modifier2_local: false,
        gzip_flag: None,
        gzip_flag_local: false,
        bind: None,
        bind_local: false,
        socket_keepalive: None,
        socket_keepalive_local: false,
        next_invalid_response: false,
        next_not_found: false,
        next_upstream_local: false,
        next_off: false,
        cache_zone: None,
        cache_local: false,
        cache_key: None,
        cache_key_local: false,
        cache_valid: Vec::new(),
        cache_valid_local: false,
        cache_methods: None,
        cache_methods_local: false,
        cache_lock: None,
        cache_lock_local: false,
        cache_lock_timeout: None,
        cache_lock_timeout_local: false,
        cache_lock_age: None,
        cache_lock_age_local: false,
        cache_stale_error: false,
        cache_stale_timeout: false,
        cache_stale_invalid_header: false,
        cache_stale_updating: false,
        cache_stale_http_500: false,
        cache_stale_http_502: false,
        cache_stale_http_503: false,
        cache_stale_http_504: false,
        cache_stale_http_403: false,
        cache_stale_http_404: false,
        cache_stale_http_429: false,
        cache_stale_local: false,
        cache_stale_off_local: false,
        cache_bypass: Vec::new(),
        bypass_here: false,
        cache_no_cache: Vec::new(),
        no_cache_here: false,
        cache_min_uses: None,
        min_uses_here: false,
        cache_revalidate: None,
        revalidate_here: false,
        cache_background_update: None,
        background_update_here: false,
        buffer_size: None,
        buffer_size_local: false,
        buffers_count: None,
        buffers_size: None,
        buffers_local: false,
        busy_buffers_size: None,
        busy_buffers_size_local: false,
        max_temp_file_size: None,
        max_temp_file_size_local: false,
        temp_file_write_size: None,
        temp_file_write_size_local: false,
        temp_path: None,
        temp_path_local: false,
        socket_rcvbuf: None,
        socket_rcvbuf_local: false,
        socket_sndbuf: None,
        socket_sndbuf_local: false,
        send_lowat: None,
        send_lowat_local: false,
    }
}

fn fresh_apps() -> AppsDraft {
    AppsDraft {
        fastcgi: fresh_proto(),
        scgi: fresh_proto(),
        uwsgi: fresh_proto(),
        memcached: fresh_proto(),
    }
}

fn child_apps(parent: &AppsDraft) -> AppsDraft {
    let mut child = parent.clone();
    for draft in [
        &mut child.fastcgi,
        &mut child.scgi,
        &mut child.uwsgi,
        &mut child.memcached,
    ] {
        // Values inherit from the parent; the "already set in this context"
        // marks belong to the context only (nginx's duplicate detection).
        draft.index_local = false;
        draft.split_local = false;
        draft.keep_conn_local = false;
        draft.buffering_local = false;
        draft.request_buffering_local = false;
        draft.ignore_headers_local = false;
        draft.intercept_errors_local = false;
        draft.next_upstream_timeout_local = false;
        draft.next_upstream_tries_local = false;
        draft.pass_request_headers_local = false;
        draft.pass_request_body_local = false;
        draft.modifier1_local = false;
        draft.modifier2_local = false;
        draft.gzip_flag_local = false;
        draft.bind_local = false;
        draft.socket_keepalive_local = false;
        draft.next_upstream_local = false;
        draft.cache_local = false;
        draft.cache_key_local = false;
        draft.cache_valid_local = false;
        draft.cache_methods_local = false;
        draft.cache_lock_local = false;
        draft.cache_lock_timeout_local = false;
        draft.cache_lock_age_local = false;
        draft.cache_stale_local = false;
        draft.cache_stale_off_local = false;
        draft.bypass_here = false;
        draft.no_cache_here = false;
        draft.min_uses_here = false;
        draft.revalidate_here = false;
        draft.background_update_here = false;
        draft.buffer_size_local = false;
        draft.buffers_local = false;
        draft.busy_buffers_size_local = false;
        draft.max_temp_file_size_local = false;
        draft.temp_file_write_size_local = false;
        draft.temp_path_local = false;
        draft.socket_rcvbuf_local = false;
        draft.socket_sndbuf_local = false;
        draft.send_lowat_local = false;
    }
    child
}

fn is_app_pass(name: &str) -> bool {
    matches!(
        name,
        "fastcgi_pass" | "scgi_pass" | "uwsgi_pass" | "memcached_pass"
    )
}

fn is_app_directive(name: &str) -> bool {
    let Some((family, _)) = name.split_once('_') else {
        return false;
    };
    matches!(family, "fastcgi" | "scgi" | "uwsgi" | "memcached")
}

fn proto_mut<'a>(draft: &'a mut AppsDraft, family: &str) -> Option<&'a mut ProtoDraft> {
    match family {
        "fastcgi" => Some(&mut draft.fastcgi),
        "scgi" => Some(&mut draft.scgi),
        "uwsgi" => Some(&mut draft.uwsgi),
        "memcached" => Some(&mut draft.memcached),
        _ => None,
    }
}

fn apply_app(
    name: &str,
    args: &[String],
    placed: &Placed,
    apps: &mut AppsDraft,
    known: &HashSet<String>,
    base: &Path,
) -> Result<(), ConfigError> {
    let Some((family, tail)) = name.split_once('_') else {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    };
    let Some(draft) = proto_mut(apps, family) else {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    };
    match tail {
        "pass" => Err(placed.invalid(format!("директива {name} не в этом блоке"))),
        "connect_timeout" => {
            draft.connect = Some(proxy_time(name, args, placed)?);
            Ok(())
        }
        "read_timeout" => {
            draft.read = Some(proxy_time(name, args, placed)?);
            Ok(())
        }
        "send_timeout" => {
            draft.send = Some(proxy_time(name, args, placed)?);
            Ok(())
        }
        "next_upstream" => parse_app_next(name, args, placed, draft, family),
        "intercept_errors" if is_app_http_proto(family) => app_flag_once(
            &mut draft.intercept_errors,
            &mut draft.intercept_errors_local,
            name,
            args,
            placed,
        ),
        "pass_request_headers" if is_app_http_proto(family) => app_flag_once(
            &mut draft.pass_request_headers,
            &mut draft.pass_request_headers_local,
            name,
            args,
            placed,
        ),
        "pass_request_body" if is_app_http_proto(family) => app_flag_once(
            &mut draft.pass_request_body,
            &mut draft.pass_request_body_local,
            name,
            args,
            placed,
        ),
        "next_upstream_timeout" if is_app_http_proto(family) || family == "memcached" => {
            if draft.next_upstream_timeout_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            let value = parse_time(&text)
                .map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
            draft.next_upstream_timeout = Some(value);
            draft.next_upstream_timeout_local = true;
            Ok(())
        }
        "next_upstream_tries" if is_app_http_proto(family) || family == "memcached" => {
            if draft.next_upstream_tries_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: не число ({text})")));
            }
            let value: u32 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: не число ({text})")))?;
            draft.next_upstream_tries = Some(value);
            draft.next_upstream_tries_local = true;
            Ok(())
        }
        "param" if family != "memcached" => {
            let (param, value, if_not_empty) = parse_app_param(name, args, placed, known)?;
            draft.params.push((param, value, if_not_empty));
            Ok(())
        }
        "hide_header" if family != "memcached" => {
            let field = one_string(args, placed)?;
            if !header_token(&field) {
                return Err(placed.invalid(format!("{name}: имя")));
            }
            draft.hide.push(field.to_ascii_lowercase());
            Ok(())
        }
        "key" if family == "memcached" => {
            let text = one_string(args, placed)?;
            let template = vars::parse_template(&text, false, known)
                .map_err(|err| placed.invalid(format!("{name}: {err}")))?;
            draft.key = Some(template);
            Ok(())
        }
        "gzip_flag" if family == "memcached" => {
            if draft.gzip_flag_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: не число ({text})")));
            }
            let value: u32 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: не число 0..4294967295 ({text})")))?;
            draft.gzip_flag = Some(value);
            draft.gzip_flag_local = true;
            Ok(())
        }
        "bind" if family == "memcached" => {
            if draft.bind_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            if args.is_empty() {
                return Err(placed.invalid(format!("{name}: адрес или off")));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid(format!("{name}: off без параметров")));
                }
                draft.bind = Some(None);
            } else {
                if args.len() > 1 {
                    return Err(placed.invalid(format!(
                        "{name}: параметр {} не поддерживается (transparent не реализован)",
                        args[1]
                    )));
                }
                draft.bind = Some(Some(parse_literal_bind(name, &args[0], placed)?));
            }
            draft.bind_local = true;
            Ok(())
        }
        "socket_keepalive" if family == "memcached" => app_flag_once(
            &mut draft.socket_keepalive,
            &mut draft.socket_keepalive_local,
            name,
            args,
            placed,
        ),
        "index" if family == "fastcgi" => {
            if draft.index_local {
                return Err(placed.invalid("fastcgi_index повторяется"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("fastcgi_index: одно имя")),
            };
            if text.is_empty()
                || text.bytes().any(|byte| {
                    byte.is_ascii_control() || byte == b'/' || byte == b'\\' || byte == b'$'
                })
            {
                return Err(placed.invalid("fastcgi_index: имя файла"));
            }
            draft.index = Some(text);
            draft.index_local = true;
            Ok(())
        }
        "split_path_info" if family == "fastcgi" => {
            if draft.split_local {
                return Err(placed.invalid("fastcgi_split_path_info повторяется"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("fastcgi_split_path_info: одно выражение")),
            };
            let pattern = vars::compile_pattern(&text, false)
                .map_err(|err| placed.invalid(format!("fastcgi_split_path_info: {err}")))?;
            if pattern.captures_len() != 3 {
                return Err(placed.invalid(format!(
                    "fastcgi_split_path_info: нужно ровно 2 группы ({text})"
                )));
            }
            draft.split = Some(pattern);
            draft.split_local = true;
            Ok(())
        }
        "keep_conn" if family == "fastcgi" => {
            if draft.keep_conn_local {
                return Err(placed.invalid("fastcgi_keep_conn повторяется"));
            }
            draft.keep_conn = Some(on_off(args, placed, name)?);
            draft.keep_conn_local = true;
            Ok(())
        }
        "buffering" if family == "fastcgi" || family == "scgi" || family == "uwsgi" => {
            app_flag_once(
                &mut draft.buffering,
                &mut draft.buffering_local,
                name,
                args,
                placed,
            )
        }
        "buffer_size" if is_app_http_proto(family) => {
            if draft.buffer_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            draft.buffer_size = Some(proxy_buffer_size(name, args, placed)?);
            draft.buffer_size_local = true;
            Ok(())
        }
        "buffers" if is_app_http_proto(family) => {
            if draft.buffers_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            let [number, size] = args else {
                return Err(placed.invalid(format!("{name}: число и размер")));
            };
            let number = parse_u32(number).map_err(|_| {
                placed.invalid(format!("{name}: неверное число буферов ({number})"))
            })?;
            if number == 0 {
                return Err(placed.invalid(format!("{name}: число буферов 0")));
            }
            let size = parse_size(size)
                .map_err(|_| placed.invalid(format!("{name}: не размер буфера ({size})")))?;
            if size == 0 {
                return Err(placed.invalid(format!("{name}: размер буфера 0")));
            }
            let count = usize::try_from(number)
                .map_err(|_| placed.invalid(format!("{name}: слишком много буферов")))?;
            let size = usize::try_from(size)
                .map_err(|_| placed.invalid(format!("{name}: слишком большой буфер")))?;
            draft.buffers_count = Some(count);
            draft.buffers_size = Some(size);
            draft.buffers_local = true;
            Ok(())
        }
        "busy_buffers_size" if is_app_http_proto(family) => {
            if draft.busy_buffers_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            draft.busy_buffers_size = Some(proxy_buffer_size(name, args, placed)?);
            draft.busy_buffers_size_local = true;
            Ok(())
        }
        "max_temp_file_size" if is_app_http_proto(family) => {
            if draft.max_temp_file_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            let [value] = args else {
                return Err(placed.invalid(format!("{name}: один размер")));
            };
            if value == "off" {
                return Err(placed.invalid(format!("{name}: не размер (off)")));
            }
            let size = parse_size(value)
                .map_err(|_| placed.invalid(format!("{name}: не размер ({value})")))?;
            draft.max_temp_file_size = Some(size);
            draft.max_temp_file_size_local = true;
            Ok(())
        }
        "temp_file_write_size" if is_app_http_proto(family) => {
            if draft.temp_file_write_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            draft.temp_file_write_size = Some(proxy_buffer_size(name, args, placed)?);
            draft.temp_file_write_size_local = true;
            Ok(())
        }
        "socket_rcvbuf" if is_app_http_proto(family) => app_socket_size_once(
            &mut draft.socket_rcvbuf,
            &mut draft.socket_rcvbuf_local,
            name,
            args,
            placed,
        ),
        "socket_sndbuf" if is_app_http_proto(family) => app_socket_size_once(
            &mut draft.socket_sndbuf,
            &mut draft.socket_sndbuf_local,
            name,
            args,
            placed,
        ),
        "send_lowat" if is_app_http_proto(family) => app_socket_size_once(
            &mut draft.send_lowat,
            &mut draft.send_lowat_local,
            name,
            args,
            placed,
        ),
        "temp_path" if is_app_http_proto(family) => {
            if draft.temp_path_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            if args.is_empty() || args.len() > 4 {
                return Err(
                    placed.invalid(format!("{name}: путь и до трёх уровней каталогов (1..3)"))
                );
            }
            reject_var_path(&args[0], placed, name)?;
            let path = config_file(base, &args[0], placed, name)?;
            let mut levels = Vec::new();
            for level in &args[1..] {
                let value = parse_u32(level)
                    .map_err(|_| placed.invalid(format!("{name}: неверный уровень ({level})")))?;
                if !(1..=3).contains(&value) {
                    return Err(placed.invalid(format!("{name}: уровень вне 1..3 ({level})")));
                }
                levels.push(value as usize);
            }
            draft.temp_path = Some((path, levels));
            draft.temp_path_local = true;
            Ok(())
        }
        "request_buffering" if is_app_http_proto(family) => app_flag_once(
            &mut draft.request_buffering,
            &mut draft.request_buffering_local,
            name,
            args,
            placed,
        ),
        "ignore_headers" if is_app_http_proto(family) => {
            if args.is_empty() {
                return Err(placed.invalid(format!("{name}: field ...")));
            }
            let mut mask = 0u32;
            for arg in args {
                let Some(bit) = crate::proxy::ignore_header_bit(arg) else {
                    return Err(placed.invalid(format!("{name}: {arg}")));
                };
                mask |= bit;
            }
            if !draft.ignore_headers_local {
                draft.ignore_headers = 0;
                draft.ignore_headers_local = true;
            }
            draft.ignore_headers |= mask;
            Ok(())
        }
        "cache_path" if is_app_http_proto(family) => {
            Err(placed.invalid(format!("директива {name} не в этом блоке")))
        }
        "cache" if is_app_http_proto(family) => parse_app_cache(name, args, placed, draft),
        "cache_key" if is_app_http_proto(family) => {
            if draft.cache_key_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            draft.cache_key = Some(parse_cache_key(&text, known, placed)?);
            draft.cache_key_local = true;
            Ok(())
        }
        "cache_valid" if is_app_http_proto(family) => {
            parse_app_cache_valid(name, args, placed, draft)
        }
        "cache_methods" if is_app_http_proto(family) => {
            parse_app_cache_methods(name, args, placed, draft)
        }
        "cache_lock" if is_app_http_proto(family) => app_flag_once(
            &mut draft.cache_lock,
            &mut draft.cache_lock_local,
            name,
            args,
            placed,
        ),
        "cache_lock_timeout" if is_app_http_proto(family) => {
            if draft.cache_lock_timeout_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            draft.cache_lock_timeout = Some(cache_lock_time(name, args, placed)?);
            draft.cache_lock_timeout_local = true;
            Ok(())
        }
        "cache_lock_age" if is_app_http_proto(family) => {
            if draft.cache_lock_age_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            draft.cache_lock_age = Some(cache_lock_time(name, args, placed)?);
            draft.cache_lock_age_local = true;
            Ok(())
        }
        "cache_use_stale" if is_app_http_proto(family) => {
            parse_app_cache_stale(name, args, placed, draft)
        }
        "cache_bypass" if is_app_http_proto(family) => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_bypass,
            &mut draft.bypass_here,
        ),
        "no_cache" if is_app_http_proto(family) => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_no_cache,
            &mut draft.no_cache_here,
        ),
        "cache_min_uses" if is_app_http_proto(family) => {
            if draft.min_uses_here {
                return Err(placed.invalid(format!("{name}: директива уже задана")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: целое число")));
            }
            let value: u64 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: целое число")))?;
            draft.cache_min_uses = Some(value);
            draft.min_uses_here = true;
            Ok(())
        }
        "cache_revalidate" if is_app_http_proto(family) => {
            if draft.revalidate_here {
                return Err(placed.invalid(format!("{name}: директива уже задана")));
            }
            draft.cache_revalidate = Some(on_off(args, placed, name)?);
            draft.revalidate_here = true;
            Ok(())
        }
        "cache_background_update" if is_app_http_proto(family) => {
            if draft.background_update_here {
                return Err(placed.invalid(format!("{name}: директива уже задана")));
            }
            draft.cache_background_update = Some(on_off(args, placed, name)?);
            draft.background_update_here = true;
            Ok(())
        }
        "modifier1" | "modifier2" if family == "uwsgi" => {
            let local = if tail == "modifier1" {
                &mut draft.modifier1_local
            } else {
                &mut draft.modifier2_local
            };
            if *local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: не число 0..255 ({text})")));
            }
            let value: u16 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: не число 0..255 ({text})")))?;
            let value =
                u8::try_from(value).map_err(|_| placed.invalid(format!("{name}: вне 0..255")))?;
            if tail == "modifier1" {
                draft.modifier1 = Some(value);
            } else {
                draft.modifier2 = Some(value);
            }
            *local = true;
            Ok(())
        }
        _ => Err(placed.invalid(format!("{name} ещё не принимается"))),
    }
}

/// The app protocols that share the HTTP upstream request/error policy:
/// FastCGI, SCGI and uWSGI. Memcached is a different protocol with its own
/// (smaller) directive set.
fn is_app_http_proto(family: &str) -> bool {
    matches!(family, "fastcgi" | "scgi" | "uwsgi")
}

/// Historical nginr caps used when `*_buffer_size` / `*_buffers` are unset.
const APP_DEFAULT_HEADER_BUFFER: usize = 64 * 1024;
const APP_DEFAULT_BUFFERS_COUNT: usize = 8;
const APP_DEFAULT_BUFFERS_SIZE: usize = 1024 * 1024;
const APP_DEFAULT_REPLY_BUFFER: usize = 8 * 1024 * 1024;

const APP_DEFAULT_MAX_TEMP_FILE_SIZE: u64 = 1024 * 1024 * 1024;

fn default_app_temp_path(family: &str) -> PathBuf {
    std::env::temp_dir().join(format!("nginr-{family}-temp"))
}

/// Merge buffer and temp-file directives like `ngx_http_proxy_merge_loc_conf`.
/// Checks run even when `*_buffering` is off.
type AppBufferMerge = (usize, usize, usize, u64, usize, PathBuf, Vec<usize>);

fn merge_app_buffers(family: &str, proto: &ProtoDraft) -> Result<AppBufferMerge, ConfigError> {
    let buffer_size = proto.buffer_size.unwrap_or(APP_DEFAULT_HEADER_BUFFER);
    let (buffers_count, buffers_size, reply_buffer) =
        match (proto.buffers_count, proto.buffers_size) {
            (Some(count), Some(size)) => {
                let reply = count.checked_mul(size).ok_or_else(|| {
                    ConfigError::Invalid(format!("{family}_buffers: слишком большой буфер"))
                })?;
                (count, size, reply)
            }
            _ => (
                APP_DEFAULT_BUFFERS_COUNT,
                APP_DEFAULT_BUFFERS_SIZE,
                APP_DEFAULT_REPLY_BUFFER,
            ),
        };
    if buffers_count < 2 {
        return Err(ConfigError::Invalid(format!(
            "there must be at least 2 \"{family}_buffers\""
        )));
    }
    let size = buffer_size.max(buffers_size);
    let busy_buffers_size = proto
        .busy_buffers_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if busy_buffers_size < size {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"{family}_buffer_size\" and one of the \"{family}_buffers\""
        )));
    }
    if busy_buffers_size > buffers_count.saturating_sub(1).saturating_mul(buffers_size) {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_busy_buffers_size\" must be less than the size of all \"{family}_buffers\" minus one buffer"
        )));
    }
    let temp_file_write_size = proto
        .temp_file_write_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if temp_file_write_size < size {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"{family}_buffer_size\" and one of the \"{family}_buffers\""
        )));
    }
    let max_temp_file_size = proto
        .max_temp_file_size
        .unwrap_or(APP_DEFAULT_MAX_TEMP_FILE_SIZE);
    if max_temp_file_size != 0 && max_temp_file_size < size as u64 {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"{family}_buffer_size\" and one of the \"{family}_buffers\""
        )));
    }
    let (temp_path, temp_levels) = proto
        .temp_path
        .clone()
        .unwrap_or_else(|| (default_app_temp_path(family), vec![1, 2]));
    Ok((
        buffer_size,
        reply_buffer,
        busy_buffers_size,
        max_temp_file_size,
        temp_file_write_size,
        temp_path,
        temp_levels,
    ))
}

/// One size for `*_socket_rcvbuf`, `*_socket_sndbuf` and `*_send_lowat`.
/// `0` is valid and cancels an inherited non-zero value.
fn app_socket_size_once(
    slot: &mut Option<usize>,
    local: &mut bool,
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if *local {
        return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
    }
    let [value] = args else {
        return Err(placed.invalid(format!("{name}: один размер")));
    };
    if value == "off" {
        return Err(placed.invalid(format!("{name}: не размер (off)")));
    }
    let size =
        parse_size(value).map_err(|_| placed.invalid(format!("{name}: не размер ({value})")))?;
    let size = usize::try_from(size)
        .map_err(|_| placed.invalid(format!("{name}: слишком большой размер")))?;
    *slot = Some(size);
    *local = true;
    Ok(())
}

/// on|off directive that may appear only once per context level, inherited
/// from the parent otherwise (nginx's ngx_conf_set_flag_slot duplicate rule).
fn app_flag_once(
    slot: &mut Option<bool>,
    local: &mut bool,
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if *local {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    *slot = Some(on_off(args, placed, name)?);
    *local = true;
    Ok(())
}

fn parse_app_next(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
    family: &str,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} без аргументов")));
    }
    let memcached = family == "memcached";
    if !draft.next_upstream_local {
        // First occurrence at this level replaces the inherited bitmask.
        draft.next_error = false;
        draft.next_timeout = false;
        draft.next_non_idempotent = false;
        draft.next_invalid_header = false;
        draft.next_invalid_response = false;
        draft.next_not_found = false;
        draft.next_off = false;
        draft.next_upstream_local = true;
    }
    if args.iter().any(|arg| arg == "off") {
        if args.len() != 1 {
            return Err(placed.invalid(format!("{name}: off отдельно")));
        }
        draft.next_error = false;
        draft.next_timeout = false;
        draft.next_non_idempotent = false;
        draft.next_invalid_header = false;
        draft.next_invalid_response = false;
        draft.next_not_found = false;
        draft.next_off = true;
        return Ok(());
    }
    for arg in args {
        match arg.as_str() {
            "error" => draft.next_error = !draft.next_off,
            "timeout" => draft.next_timeout = !draft.next_off,
            "non_idempotent" if !memcached => draft.next_non_idempotent = !draft.next_off,
            "invalid_header" if !memcached => draft.next_invalid_header = !draft.next_off,
            "invalid_response" if memcached => draft.next_invalid_response = !draft.next_off,
            "not_found" if memcached => draft.next_not_found = !draft.next_off,
            _ => return Err(placed.invalid(format!("{arg} ещё не принимается"))),
        }
    }
    Ok(())
}

fn parse_app_param(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(String, vars::Template, bool), ConfigError> {
    let (param, value, if_not_empty) = match args {
        [param, value] => (param, value, false),
        [param, value, flag] if flag.as_str() == "if_not_empty" => (param, value, true),
        // `fastcgi_param name value if_not_empty;` — единственный допустимый
        // третий аргумент (nginx ngx_http_upstream_param_set_slot). Любой
        // другой (и другое число аргументов) отвергается при загрузке.
        [_, _, other] => {
            return Err(placed.invalid(format!("{name}: третий аргумент — if_not_empty ({other})")))
        }
        _ => return Err(placed.invalid(format!("{name}: имя и значение"))),
    };
    if param.is_empty()
        || !param
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(placed.invalid(format!("{name}: имя")));
    }
    if value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid(format!("{name}: перевод строки в значении")));
    }
    let template = vars::parse_template(value, false, known)
        .map_err(|err| placed.invalid(format!("{name}: {err}")))?;
    Ok((param.clone(), template, if_not_empty))
}

fn parse_app_pass_into(
    name: &str,
    args: &[String],
    placed: &Placed,
    location: &mut BuiltLocation,
) -> Result<(), ConfigError> {
    if let Some(existing) = &location.app {
        if existing.directive == name {
            return Err(placed.invalid(format!("{name} повторяется")));
        }
        return Err(placed.invalid(format!("{name} вместе с {}", existing.directive)));
    }
    if location.pass.is_some() {
        return Err(placed.invalid(format!("{name} вместе с proxy_pass")));
    }
    if location.grpc.is_some() {
        return Err(placed.invalid(format!("{name} вместе с grpc_pass")));
    }
    location.app = Some(parse_app_pass(name, args, placed)?);
    Ok(())
}

fn parse_app_pass(name: &str, args: &[String], placed: &Placed) -> Result<ParsedApp, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid(format!("переменные в {name} ещё не принимается")));
    }
    let (directive, kind) = match name {
        "fastcgi_pass" => ("fastcgi_pass", crate::apps::Kind::Fastcgi),
        "scgi_pass" => ("scgi_pass", crate::apps::Kind::Scgi),
        "uwsgi_pass" => ("uwsgi_pass", crate::apps::Kind::Uwsgi),
        "memcached_pass" => ("memcached_pass", crate::apps::Kind::Memcached),
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    };
    let target = if let Some(path) = unix_socket_suffix(&raw) {
        // Unix-сокет поддерживают все три HTTP-протокола приложений
        // (ngx_http_{fastcgi,scgi,uwsgi}_module, like nginx); memcached
        // сохраняет прежний отказ.
        if kind == crate::apps::Kind::Memcached {
            return Err(placed.invalid(format!("{name}: unix ещё не принимается")));
        }
        if path.is_empty()
            || !path.starts_with('/')
            || path
                .bytes()
                .any(|byte| byte == 0 || byte.is_ascii_control())
        {
            return Err(placed.invalid(format!("{name}: unix:/путь к сокету")));
        }
        AppTarget::Unix(PathBuf::from(path))
    } else if let Ok(addr) = app_socket(&raw) {
        AppTarget::Addr(addr)
    } else if raw.parse::<IpAddr>().is_ok() {
        return Err(placed.invalid(format!("{name}: адрес или upstream")));
    } else if let Some((host, Some(port))) = hostname_with_port(&raw) {
        // Прямое имя хоста (`fastcgi_pass php-fpm:9000`): разрешается
        // системным resolver'ом при загрузке конфига, как в upstream server.
        AppTarget::Host { host, port }
    } else if upstream_name(&raw) {
        AppTarget::Name(raw)
    } else {
        return Err(placed.invalid(format!("{name}: адрес или upstream")));
    };
    Ok(ParsedApp {
        directive,
        kind,
        target,
    })
}

/// `unix:/path` prefix (case-insensitive scheme, like the pass directives).
fn unix_socket_suffix(raw: &str) -> Option<&str> {
    raw.get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("unix:"))
        .map(|_| &raw[5..])
}

fn app_socket(text: &str) -> Result<SocketAddr, ()> {
    // Numeric `ip:port` / `[ipv6]:port`. Everything else (including
    // `localhost`) goes through `hostname_with_port` and the startup system
    // resolver below, like a plain nginx fastcgi_pass hostname.
    text.parse::<SocketAddr>().map_err(|_| ())
}

fn app_host_label(target: &AppTarget) -> String {
    match target {
        AppTarget::Addr(addr) => addr.to_string(),
        AppTarget::Unix(path) => format!("unix:{}", path.display()),
        AppTarget::Name(name) => name.clone(),
        AppTarget::Host { host, port } => format!("{host}:{port}"),
    }
}

fn build_app(
    parsed: ParsedApp,
    draft: &AppsDraft,
    upstreams: &BTreeMap<String, Arc<Group>>,
    caches: &BTreeMap<String, Arc<CacheZone>>,
    root: Option<String>,
) -> Result<crate::apps::App, ConfigError> {
    let proto = match parsed.kind {
        crate::apps::Kind::Fastcgi => &draft.fastcgi,
        crate::apps::Kind::Scgi => &draft.scgi,
        crate::apps::Kind::Uwsgi => &draft.uwsgi,
        crate::apps::Kind::Memcached => &draft.memcached,
    };
    let host_label = app_host_label(&parsed.target);
    let (addrs, group) = match parsed.target {
        AppTarget::Addr(addr) => (vec![crate::apps::Endpoint::Tcp(addr)], None),
        AppTarget::Unix(path) => (vec![crate::apps::Endpoint::Unix(path)], None),
        AppTarget::Name(name) => {
            let group = upstreams
                .get(name.as_str())
                .cloned()
                .ok_or_else(|| ConfigError::Invalid(format!("нет upstream {name}")))?;
            let addrs = group.live_endpoints();
            (addrs, Some(group))
        }
        AppTarget::Host { host, port } => {
            // Как upstream server/proxy_pass без resolver: системный
            // resolver один раз на конфигурацию, все A/AAAA (IPv4 сначала).
            let addrs = os_resolve_host(&host, port).map_err(|err| {
                ConfigError::Invalid(format!("не удалось разрешить {host}: {err}"))
            })?;
            if addrs.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "имя {host} не разрешается в адрес"
                )));
            }
            (
                addrs.into_iter().map(crate::apps::Endpoint::Tcp).collect(),
                None,
            )
        }
    };
    let seconds = Duration::from_secs(60);
    let params = proto
        .params
        .iter()
        .map(|(name, value, if_not_empty)| crate::apps::Param {
            name: name.clone(),
            value: value.clone(),
            if_not_empty: *if_not_empty,
        })
        .collect();
    let (cache, cache_key, cache_valid, cache_methods) = if matches!(
        parsed.kind,
        crate::apps::Kind::Fastcgi | crate::apps::Kind::Scgi | crate::apps::Kind::Uwsgi
    ) {
        let cache = match &proto.cache_zone {
            Some(None) | None => None,
            Some(Some(name)) => Some(
                caches
                    .get(name)
                    .cloned()
                    .ok_or_else(|| ConfigError::Invalid(format!("нет zone {name}")))?,
            ),
        };
        (
            cache,
            proto
                .cache_key
                .clone()
                .unwrap_or_else(crate::proxy::default_cache_key),
            proto.cache_valid.clone(),
            crate::proxy::cache_methods(&proto.cache_methods),
        )
    } else {
        (
            None,
            crate::proxy::default_cache_key(),
            Vec::new(),
            crate::proxy::cache_methods(&None),
        )
    };
    let (
        header_buffer_size,
        reply_buffer_size,
        busy_buffers_size,
        max_temp_file_size,
        temp_file_write_size,
        temp_path,
        temp_levels,
    ) = match parsed.kind {
        crate::apps::Kind::Fastcgi => merge_app_buffers("fastcgi", proto)?,
        crate::apps::Kind::Scgi => merge_app_buffers("scgi", proto)?,
        crate::apps::Kind::Uwsgi => merge_app_buffers("uwsgi", proto)?,
        crate::apps::Kind::Memcached => (
            APP_DEFAULT_HEADER_BUFFER,
            APP_DEFAULT_REPLY_BUFFER,
            APP_DEFAULT_HEADER_BUFFER.saturating_mul(2),
            0,
            APP_DEFAULT_HEADER_BUFFER.saturating_mul(2),
            default_app_temp_path("memcached"),
            vec![1, 2],
        ),
    };
    Ok(crate::apps::open(crate::apps::Spec {
        kind: parsed.kind,
        addrs,
        params,
        hide: proto.hide.clone(),
        key: proto.key.clone(),
        index: proto.index.clone(),
        split: proto.split.clone(),
        root,
        connect_timeout: proto.connect.unwrap_or(seconds),
        read_timeout: proto.read.unwrap_or(seconds),
        send_timeout: proto.send.unwrap_or(seconds),
        next_error: proto.next_error,
        next_timeout: proto.next_timeout,
        next_non_idempotent: proto.next_non_idempotent,
        next_invalid_header: proto.next_invalid_header,
        intercept_errors: proto.intercept_errors.unwrap_or(false),
        next_upstream_timeout: proto.next_upstream_timeout.unwrap_or(Duration::ZERO),
        next_upstream_tries: proto.next_upstream_tries.unwrap_or(0),
        pass_request_headers: proto.pass_request_headers.unwrap_or(true),
        pass_request_body: proto.pass_request_body.unwrap_or(true),
        keep_conn: proto.keep_conn.unwrap_or(false),
        buffering: proto.buffering.unwrap_or(true),
        request_buffering: proto.request_buffering.unwrap_or(true),
        ignore_headers: proto.ignore_headers,
        modifier1: proto.modifier1.unwrap_or(0),
        modifier2: proto.modifier2.unwrap_or(0),
        gzip_flag: proto.gzip_flag.unwrap_or(0),
        bind: proto.bind.flatten(),
        socket_keepalive: proto.socket_keepalive.unwrap_or(false),
        next_invalid_response: proto.next_invalid_response,
        next_not_found: proto.next_not_found,
        group,
        host_label,
        cache,
        cache_key,
        cache_valid,
        cache_methods,
        cache_lock: proto.cache_lock.unwrap_or(false),
        cache_lock_timeout: proto.cache_lock_timeout.unwrap_or(Duration::from_secs(5)),
        cache_lock_age: proto.cache_lock_age.unwrap_or(Duration::from_secs(5)),
        cache_stale_error: proto.cache_stale_error,
        cache_stale_timeout: proto.cache_stale_timeout,
        cache_stale_invalid_header: proto.cache_stale_invalid_header,
        cache_stale_updating: proto.cache_stale_updating,
        cache_stale_http_500: proto.cache_stale_http_500,
        cache_stale_http_502: proto.cache_stale_http_502,
        cache_stale_http_503: proto.cache_stale_http_503,
        cache_stale_http_504: proto.cache_stale_http_504,
        cache_stale_http_403: proto.cache_stale_http_403,
        cache_stale_http_404: proto.cache_stale_http_404,
        cache_stale_http_429: proto.cache_stale_http_429,
        cache_bypass: proto.cache_bypass.clone(),
        cache_no_cache: proto.cache_no_cache.clone(),
        cache_min_uses: proto.cache_min_uses.unwrap_or(1),
        cache_revalidate: proto.cache_revalidate.unwrap_or(false),
        cache_background_update: proto.cache_background_update.unwrap_or(false),
        header_buffer_size,
        reply_buffer_size,
        busy_buffers_size,
        max_temp_file_size,
        temp_file_write_size,
        temp_path,
        temp_levels,
        socket_rcvbuf: proto.socket_rcvbuf.unwrap_or(0),
        socket_sndbuf: proto.socket_sndbuf.unwrap_or(0),
        send_lowat: proto.send_lowat.unwrap_or(0),
    }))
}

#[derive(Clone)]
struct BodyDraft {
    filters: Vec<crate::config::SubFilter>,
    /// `sub_filter` уже задан на этом уровне: первый локальный очищает
    /// унаследованный список, следующие добавляются к нему (nginx 1.9.4).
    filters_local: bool,
    once: Option<bool>,
    once_local: bool,
    last_modified: Option<bool>,
    last_modified_local: bool,
    types: Option<Vec<String>>,
    types_local: bool,
    ssi_types: Option<Vec<String>>,
    ssi_types_local: bool,
    ssi_value_length: Option<usize>,
    ssi_value_length_local: bool,
    addition_types: Option<Vec<String>>,
    addition_types_local: bool,
    before: Option<String>,
    before_local: bool,
    after: Option<String>,
    after_local: bool,
    /// `charset NAME`; `None` — `off`/не задано. `Some` может быть унаследован.
    charset: Option<String>,
    charset_local: bool,
    source_charset: Option<String>,
    source_charset_local: bool,
    override_charset: Option<bool>,
    override_charset_local: bool,
    charset_types: Option<Vec<String>>,
    charset_types_local: bool,
    /// Пользовательские таблицы `charset_map` — только http, потом
    /// раскладываются во все server/location после разбора всего http-блока
    /// (nginx не зависит от порядка блоков).
    charset_maps: Vec<crate::config::CharsetMap>,
    ssi: Option<bool>,
}

fn fresh_body() -> BodyDraft {
    BodyDraft {
        filters: Vec::new(),
        filters_local: false,
        once: None,
        once_local: false,
        last_modified: None,
        last_modified_local: false,
        types: None,
        types_local: false,
        ssi_types: None,
        ssi_types_local: false,
        ssi_value_length: None,
        ssi_value_length_local: false,
        addition_types: None,
        addition_types_local: false,
        before: None,
        before_local: false,
        after: None,
        after_local: false,
        charset: None,
        charset_local: false,
        source_charset: None,
        source_charset_local: false,
        override_charset: None,
        override_charset_local: false,
        charset_types: None,
        charset_types_local: false,
        charset_maps: Vec::new(),
        ssi: None,
    }
}

fn child_body(parent: &BodyDraft) -> BodyDraft {
    let mut child = parent.clone();
    child.filters_local = false;
    child.once_local = false;
    child.last_modified_local = false;
    child.types_local = false;
    child.ssi_types_local = false;
    child.ssi_value_length_local = false;
    child.addition_types_local = false;
    child.before_local = false;
    child.after_local = false;
    child.charset_local = false;
    child.source_charset_local = false;
    child.override_charset_local = false;
    child.charset_types_local = false;
    child
}

fn finish_body(draft: &BodyDraft) -> BodyEdit {
    let types = with_html(draft.types.clone());
    BodyEdit {
        sub_filters: draft.filters.clone(),
        sub_once: draft.once.unwrap_or(true),
        sub_last_modified: draft.last_modified.unwrap_or(false),
        sub_types: types,
        ssi_types: with_html(draft.ssi_types.clone()),
        ssi_value_length: draft
            .ssi_value_length
            .unwrap_or(super::model::DEFAULT_SSI_VALUE_LENGTH),
        addition_types: with_html(draft.addition_types.clone()),
        before: draft.before.clone(),
        after: draft.after.clone(),
        charset: draft.charset.clone(),
        charset_utf8: draft
            .charset
            .as_deref()
            .is_some_and(|name| name.eq_ignore_ascii_case("utf-8")),
        source_charset: draft.source_charset.clone(),
        override_charset: draft.override_charset.unwrap_or(false),
        charset_types: draft
            .charset_types
            .clone()
            .unwrap_or_else(crate::reply::charset::default_types),
        charset_maps: draft.charset_maps.clone(),
        ssi: draft.ssi.unwrap_or(false),
        jail: None,
        doc_uri: String::new(),
        ..BodyEdit::default()
    }
}

/// nginx `ngx_http_types_slot` всегда добавляет к локальному списку
/// `text/html` (и наследует его по умолчанию), поэтому фильтр срабатывает
/// для HTML независимо от перечисленных MIME-типов.
fn with_html(types: Option<Vec<String>>) -> Vec<String> {
    let mut types = types.unwrap_or_else(|| vec!["text/html".to_string()]);
    if !types
        .iter()
        .any(|item| item.eq_ignore_ascii_case("text/html"))
    {
        types.push("text/html".to_string());
    }
    types
}

fn is_body_directive(name: &str) -> bool {
    matches!(
        name,
        "sub_filter"
            | "sub_filter_once"
            | "sub_filter_types"
            | "sub_filter_last_modified"
            | "addition_types"
            | "add_before_body"
            | "add_after_body"
            | "charset"
            | "source_charset"
            | "override_charset"
            | "charset_types"
            | "charset_map"
            | "ssi"
    ) || name.starts_with("ssi_")
}

fn apply_body(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut BodyDraft,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    match name {
        "sub_filter" => {
            if args.len() != 2 {
                return Err(placed.invalid("sub_filter: строка и замена"));
            }
            if args[0].is_empty() {
                return Err(placed.invalid("sub_filter: пустая строка"));
            }
            if draft.filters_local && draft.filters.len() == 255 {
                return Err(placed.invalid("sub_filter: не более 255 строк"));
            }
            // nginx приводит аргумент-шаблон к нижнему регистру до компиляции
            // complex value, поэтому имена переменных в шаблоне тоже становятся
            // строчными; раскрытый шаблон фильтр дополнительно привёл к нижнему.
            let search = args[0].to_ascii_lowercase();
            let search =
                vars::parse_template(&search, false, known).map_err(|err| placed.invalid(err))?;
            let replacement =
                vars::parse_template(&args[1], false, known).map_err(|err| placed.invalid(err))?;
            if !draft.filters_local {
                draft.filters.clear();
                draft.filters_local = true;
            }
            draft.filters.push(crate::config::SubFilter {
                search,
                replacement,
            });
        }
        "sub_filter_once" => {
            if draft.once_local {
                return Err(placed.invalid("sub_filter_once повторяется"));
            }
            draft.once = Some(on_off(args, placed, name)?);
            draft.once_local = true;
        }
        "sub_filter_types" => {
            let types = body_types(args, placed, "sub_filter_types")?;
            merge_body_types(&mut draft.types, &mut draft.types_local, types);
        }
        "ssi_types" => {
            let types = body_types(args, placed, "ssi_types")?;
            merge_body_types(&mut draft.ssi_types, &mut draft.ssi_types_local, types);
        }
        "addition_types" => {
            let types = body_types(args, placed, "addition_types")?;
            merge_body_types(
                &mut draft.addition_types,
                &mut draft.addition_types_local,
                types,
            );
        }
        "ssi_value_length" => {
            if draft.ssi_value_length_local {
                return Err(placed.invalid("ssi_value_length повторяется"));
            }
            let text = one_string(args, placed)?;
            let value = parse_ssi_value_length(&text)
                .map_err(|_| placed.invalid(format!("ssi_value_length: не размер ({text})")))?;
            draft.ssi_value_length = Some(value);
            draft.ssi_value_length_local = true;
        }
        "sub_filter_last_modified" => {
            if draft.last_modified_local {
                return Err(placed.invalid("sub_filter_last_modified повторяется"));
            }
            draft.last_modified = Some(on_off(args, placed, name)?);
            draft.last_modified_local = true;
        }
        "add_before_body" => {
            set_body_uri(
                &mut draft.before,
                &mut draft.before_local,
                name,
                args,
                placed,
            )?;
        }
        "add_after_body" => {
            set_body_uri(&mut draft.after, &mut draft.after_local, name, args, placed)?;
        }
        "charset" => {
            if draft.charset_local {
                return Err(placed.invalid("charset повторяется"));
            }
            let value = one_string(args, placed)?;
            if value.eq_ignore_ascii_case("off") {
                draft.charset = None;
            } else {
                // Известность имени проверяется после разбора всего http:
                // charset_map может стоять в любом месте http-блока (в том
                // числе после location) и регистрирует имена кодировок.
                draft.charset = Some(value);
            }
            draft.charset_local = true;
        }
        "source_charset" => {
            if draft.source_charset_local {
                return Err(placed.invalid("source_charset повторяется"));
            }
            let value = one_string(args, placed)?;
            if value.eq_ignore_ascii_case("off") {
                return Err(placed
                    .invalid("source_charset: off не поддерживается (не задавайте директиву)"));
            }
            // См. комментарий к charset: имя может быть определено
            // charset_map ниже в http-блоке.
            draft.source_charset = Some(value);
            draft.source_charset_local = true;
        }
        "override_charset" => {
            if draft.override_charset_local {
                return Err(placed.invalid("override_charset повторяется"));
            }
            draft.override_charset = Some(on_off(args, placed, name)?);
            draft.override_charset_local = true;
        }
        "charset_types" => {
            let types = body_types(args, placed, "charset_types")?;
            merge_body_types(
                &mut draft.charset_types,
                &mut draft.charset_types_local,
                types,
            );
        }
        "charset_map" => {
            return Err(placed.invalid("charset_map: нужен блок { from to { ... } }"));
        }
        "ssi" => draft.ssi = Some(on_off(args, placed, name)?),
        name if name.starts_with("ssi_") => {
            return Err(placed.invalid(format!("{name} ещё не принимается")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

/// `charset_map from to { hex-src hex-dst ... }` (только http).
fn parse_charset_map(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    maps: &mut Vec<crate::config::CharsetMap>,
) -> Result<(), ConfigError> {
    let [from, to] = args else {
        return Err(placed.invalid("charset_map: две кодировки"));
    };
    if from.eq_ignore_ascii_case(to) {
        return Err(placed.invalid(format!(
            "charset_map между одной и той же кодировкой \"{from}\""
        )));
    }
    // ngx_http_charset_map_block: пара в любом направлении считается
    // дубликатом (charset indices уже сравниваются без учёта регистра).
    if maps.iter().any(|map| {
        (map.from.eq_ignore_ascii_case(from) && map.to.eq_ignore_ascii_case(to))
            || (map.from.eq_ignore_ascii_case(to) && map.to.eq_ignore_ascii_case(from))
    }) {
        return Err(placed.invalid(format!(
            "charset_map между \"{from}\" и \"{to}\" повторяется"
        )));
    }
    let mut entries = Vec::with_capacity(body.len());
    for stmt in body {
        match stmt {
            Stmt::Dir { name, args, .. } => {
                let entry_placed = place_of(stmt);
                if args.len() != 1 {
                    return Err(
                        entry_placed.invalid("charset_map: запись — два hex-значения (src dst)")
                    );
                }
                entries.push((name.clone(), args[0].clone()));
            }
            other => {
                return Err(place_of(other)
                    .invalid("charset_map: внутри блока допустимы только пары hex-значений"));
            }
        }
    }
    let map = crate::reply::charset::build_map(from, to, &entries)
        .map_err(|message| placed.invalid(message))?;
    maps.push(map);
    Ok(())
}

/// Имя кодировки известно, если его понимает `encoding_rs` либо оно
/// участвует в каком-нибудь `charset_map` (nginx `ngx_http_add_charset`
/// регистрирует имена из charset_map даже без встроенной таблицы).
fn charset_name_known(name: &str, maps: &[crate::config::CharsetMap]) -> bool {
    crate::reply::charset::resolve(name).is_some()
        || maps
            .iter()
            .any(|map| map.from.eq_ignore_ascii_case(name) || map.to.eq_ignore_ascii_case(name))
}

/// Проверка имён и пары `charset`/`source_charset` после разбора всего http:
/// в nginx charset_map регистрирует charset по всему http независимо от
/// порядка, а пара без таблицы (и без встроенной перекодировки) — ошибка
/// конфигурации `no "charset_map" between the charsets`.
fn validate_charset_body(
    body: &BodyDraft,
    maps: &[crate::config::CharsetMap],
) -> Result<(), ConfigError> {
    if let Some(name) = body.charset.as_deref() {
        if !charset_name_known(name, maps) {
            return Err(ConfigError::Invalid(format!(
                "charset: кодировка не поддерживается ({name})"
            )));
        }
    }
    if let Some(name) = body.source_charset.as_deref() {
        if !charset_name_known(name, maps) {
            return Err(ConfigError::Invalid(format!(
                "source_charset: кодировка не поддерживается ({name})"
            )));
        }
    }
    if let (Some(destination), Some(source)) =
        (body.charset.as_deref(), body.source_charset.as_deref())
    {
        if !source.eq_ignore_ascii_case(destination) {
            let custom = crate::reply::charset::custom_map(maps, source, destination).is_some();
            let builtin = crate::reply::charset::resolve(source).is_some()
                && crate::reply::charset::resolve(destination).is_some();
            if !custom && !builtin {
                return Err(ConfigError::Invalid(format!(
                    "no \"charset_map\" between the charsets \"{source}\" and \"{destination}\""
                )));
            }
        }
    }
    Ok(())
}

/// `ngx_http_types_slot`: первый локальный `*_types` заменяет унаследованный
/// список, следующие на том же уровне дописывают уникальные типы. `*`
/// поглощает весь список и игнорирует всё, что задано после него на уровне.
fn merge_body_types(slot: &mut Option<Vec<String>>, local: &mut bool, types: Vec<String>) {
    if !*local {
        *slot = Some(types);
        *local = true;
        return;
    }
    let Some(existing) = slot.as_mut() else {
        return;
    };
    if existing.len() == 1 && existing[0] == "*" {
        // nginx после `*` игнорирует остальные аргументы и последующие
        // одноимённые директивы на том же уровне.
    } else if types.len() == 1 && types[0] == "*" {
        *existing = types;
    } else {
        for item in types {
            if !existing.iter().any(|known| known == &item) {
                existing.push(item);
            }
        }
    }
}

/// `ssi_value_length` в nginx использует `ngx_conf_set_size_slot` и
/// `ngx_parse_size`: только десятичные цифры и необязательный суффикс k/K или
/// m/M (суффикс g/G для size-слота не поддерживается).
fn parse_ssi_value_length(text: &str) -> Result<usize, ()> {
    let (number, factor) = if let Some(number) = text.strip_suffix(['k', 'K']) {
        (number, 1024usize)
    } else if let Some(number) = text.strip_suffix(['m', 'M']) {
        (number, 1024 * 1024)
    } else {
        (text, 1)
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let number: usize = number.parse().map_err(|_| ())?;
    number.checked_mul(factor).ok_or(())
}

fn set_body_uri(
    slot: &mut Option<String>,
    local: &mut bool,
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if *local && slot.is_some() {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    let raw = one_string(args, placed)?;
    local_body_uri(name, &raw, placed)?;
    *slot = Some(raw);
    *local = true;
    Ok(())
}

fn local_body_uri(name: &str, raw: &str, placed: &Placed) -> Result<(), ConfigError> {
    if raw.contains('$') {
        return Err(placed.invalid(format!("{name}: ещё не принимается")));
    }
    if !raw.starts_with('/') || raw.contains("://") {
        return Err(placed.invalid(format!("{name}: локальный URI")));
    }
    let decoded = decode_pct(raw).map_err(|_| placed.invalid(format!("{name}: путь")))?;
    if path_leaves_root(&decoded) {
        return Err(placed.invalid(format!("{name}: путь вне каталога")));
    }
    Ok(())
}

fn path_leaves_root(path: &str) -> bool {
    path.as_bytes().contains(&0)
        || path
            .split(['/', '\\'])
            .any(|comp| comp == ".." || comp.contains([':', '\0']))
}

fn decode_pct(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_digit(bytes[index + 1])?;
            let lo = hex_digit(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_digit(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

fn body_types(args: &[String], placed: &Placed, name: &str) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} пуст")));
    }
    let mut out = Vec::new();
    for arg in args {
        if arg == "*" {
            return Ok(vec!["*".to_string()]);
        }
        let base = arg
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.is_empty()
            || !base.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+')
            })
        {
            return Err(placed.invalid(format!("{name}: недопустимый MIME-тип ({arg})")));
        }
        if !out.iter().any(|item| item == &base) {
            out.push(base);
        }
    }
    Ok(out)
}

/// Биты «директива уже задана на этом уровне» для ядровых HTTP-переключателей
/// (nginx отвергает повтор в одном блоке как duplicate directive).
const CORE_SERVER_TOKENS: u32 = 1 << 0;
const CORE_ETAG: u32 = 1 << 1;
const CORE_IF_MODIFIED_SINCE: u32 = 1 << 2;
const CORE_ABSOLUTE_REDIRECT: u32 = 1 << 3;
const CORE_PORT_IN_REDIRECT: u32 = 1 << 4;
const CORE_SERVER_NAME_IN_REDIRECT: u32 = 1 << 5;
const CORE_RECURSIVE_ERROR_PAGES: u32 = 1 << 6;
const CORE_DISABLE_SYMLINKS: u32 = 1 << 7;
const CORE_MERGE_SLASHES: u32 = 1 << 8;
const CORE_UNDERSCORES_IN_HEADERS: u32 = 1 << 9;
const CORE_IGNORE_INVALID_HEADERS: u32 = 1 << 10;
const CORE_CHUNKED_TRANSFER_ENCODING: u32 = 1 << 11;

/// `add_header_inherit on|off|merge` (nginx 1.29.3+).
#[derive(Clone, Copy, PartialEq, Eq)]
enum HeaderInherit {
    On,
    Off,
    Merge,
}

#[derive(Clone)]
struct ReplyDraft {
    /// Ядровые переключатели этого уровня; `None` наследуется от родителя.
    server_tokens: Option<ServerTokens>,
    etag: Option<bool>,
    if_modified_since: Option<IfModifiedSince>,
    absolute_redirect: Option<bool>,
    port_in_redirect: Option<bool>,
    server_name_in_redirect: Option<bool>,
    recursive_error_pages: Option<bool>,
    disable_symlinks: Option<(DisableSymlinks, Option<PathBuf>)>,
    merge_slashes: Option<bool>,
    underscores_in_headers: Option<bool>,
    ignore_invalid_headers: Option<bool>,
    chunked_transfer_encoding: Option<bool>,
    /// Биты CORE_* для этого уровня (сбрасываются в child_reply).
    core_set: u32,
    /// `client_body_buffer_size` / `client_body_temp_path`; `None` наследуется.
    client_body_buffer_size: Option<usize>,
    client_body_temp_path: Option<(PathBuf, Vec<usize>)>,
    /// Биты 1/2 — директивы тела уже заданы на этом уровне (duplicate).
    client_body_seen: u8,
    gzip_on: Option<bool>,
    gzip_level: Option<u32>,
    gzip_min: Option<u64>,
    gzip_types: Option<Vec<String>>,
    gzip_vary: Option<bool>,
    gzip_http: Option<u8>,
    gzip_proxied: Option<bool>,
    gzip_disable: Vec<regex::Regex>,
    gzip_static: Option<GzipStatic>,
    gunzip: Option<bool>,
    gunzip_local: bool,
    expires: Option<Expires>,
    /// `expires` уже задан именно на этом уровне (nginx отвергает дубли).
    expires_local: bool,
    max_ranges: Option<u32>,
    limit_rate: Option<u64>,
    limit_rate_after: Option<u64>,
    headers: Vec<AddHeader>,
    own_headers: Vec<AddHeader>,
    headers_inherit: HeaderInherit,
    headers_inherit_local: bool,
    trailers: Vec<AddHeader>,
    own_trailers: Vec<AddHeader>,
    trailers_inherit: HeaderInherit,
    trailers_inherit_local: bool,
    keepalive_timeout: Option<Duration>,
    keepalive_requests: Option<u32>,
    slice: Option<u64>,
    /// Унаследованная (или встроенная) таблица плюс локальные `types`.
    types: ContentTypes,
    /// `None` — на этом уровне своих `access_log` нет (наследуем); `Some`
    /// замещает унаследованный набор целиком; пустой вектор — `off`.
    access_logs: Option<Vec<Arc<AccessLogSink>>>,
    /// Были ли уже директивы `access_log` именно на этом уровне.
    access_log_own: bool,
    /// Действующий error_log контекста (наследуется как значение).
    error_log: Option<ErrorLog>,
    /// Были ли уже директивы `error_log` именно на этом уровне.
    error_log_own: bool,
}

fn fresh_reply() -> ReplyDraft {
    ReplyDraft {
        server_tokens: None,
        etag: None,
        if_modified_since: None,
        absolute_redirect: None,
        port_in_redirect: None,
        server_name_in_redirect: None,
        recursive_error_pages: None,
        disable_symlinks: None,
        merge_slashes: None,
        underscores_in_headers: None,
        ignore_invalid_headers: None,
        chunked_transfer_encoding: None,
        core_set: 0,
        client_body_buffer_size: None,
        client_body_temp_path: None,
        client_body_seen: 0,
        gzip_on: None,
        gzip_level: None,
        gzip_min: None,
        gzip_types: None,
        gzip_vary: None,
        gzip_http: None,
        gzip_proxied: None,
        gzip_disable: Vec::new(),
        gzip_static: None,
        gunzip: None,
        gunzip_local: false,
        expires: None,
        expires_local: false,
        max_ranges: None,
        limit_rate: None,
        limit_rate_after: None,
        headers: Vec::new(),
        own_headers: Vec::new(),
        headers_inherit: HeaderInherit::On,
        headers_inherit_local: false,
        trailers: Vec::new(),
        own_trailers: Vec::new(),
        trailers_inherit: HeaderInherit::On,
        trailers_inherit_local: false,
        keepalive_timeout: None,
        keepalive_requests: None,
        slice: None,
        types: ContentTypes::default(),
        access_logs: None,
        access_log_own: false,
        error_log: None,
        error_log_own: false,
    }
}

fn effective_headers(draft: &ReplyDraft) -> Vec<AddHeader> {
    if draft.own_headers.is_empty() {
        if draft.headers_inherit == HeaderInherit::Off {
            return Vec::new();
        }
        return draft.headers.clone();
    }
    match draft.headers_inherit {
        // nginx: ngx_array_push_n(conf->headers, prev->headers->nelts) —
        // сначала заголовки текущего уровня, затем унаследованные.
        HeaderInherit::Merge => {
            let mut all = draft.own_headers.clone();
            all.extend(draft.headers.iter().cloned());
            all
        }
        HeaderInherit::On | HeaderInherit::Off => draft.own_headers.clone(),
    }
}

fn effective_trailers(draft: &ReplyDraft) -> Vec<AddHeader> {
    if draft.own_trailers.is_empty() {
        if draft.trailers_inherit == HeaderInherit::Off {
            return Vec::new();
        }
        return draft.trailers.clone();
    }
    match draft.trailers_inherit {
        HeaderInherit::Merge => {
            let mut all = draft.own_trailers.clone();
            all.extend(draft.trailers.iter().cloned());
            all
        }
        HeaderInherit::On | HeaderInherit::Off => draft.own_trailers.clone(),
    }
}

fn child_reply(parent: &ReplyDraft) -> ReplyDraft {
    let mut child = parent.clone();
    child.headers = effective_headers(parent);
    child.own_headers.clear();
    child.headers_inherit_local = false;
    child.trailers = effective_trailers(parent);
    child.own_trailers.clear();
    child.trailers_inherit_local = false;
    child.access_log_own = false;
    child.error_log_own = false;
    child.gunzip_local = false;
    child.expires_local = false;
    // Ядровые значения унаследованы, но на новом уровне их можно задать снова.
    child.core_set = 0;
    child.client_body_seen = 0;
    child
}

fn finish_reply(draft: &ReplyDraft, body: &BodyDraft) -> Reply {
    let client_body_defaults = ClientBody::default();
    let (client_body_temp_path, client_body_temp_levels) =
        draft.client_body_temp_path.clone().unwrap_or_else(|| {
            (
                client_body_defaults.temp_path.clone(),
                client_body_defaults.temp_levels.clone(),
            )
        });
    let mut types = draft
        .gzip_types
        .clone()
        .unwrap_or_else(|| vec!["text/html".to_string()]);
    if !types.iter().any(|item| item == "text/html") {
        types.push("text/html".to_string());
    }
    let core = HttpCore {
        server_tokens: draft.server_tokens.unwrap_or(ServerTokens::On),
        etag: draft.etag.unwrap_or(true),
        if_modified_since: draft.if_modified_since.unwrap_or(IfModifiedSince::Exact),
        absolute_redirect: draft.absolute_redirect.unwrap_or(true),
        port_in_redirect: draft.port_in_redirect.unwrap_or(true),
        server_name_in_redirect: draft.server_name_in_redirect.unwrap_or(false),
        recursive_error_pages: draft.recursive_error_pages.unwrap_or(false),
        disable_symlinks: draft
            .disable_symlinks
            .as_ref()
            .map(|(mode, _)| *mode)
            .unwrap_or(DisableSymlinks::Off),
        disable_symlinks_from: draft
            .disable_symlinks
            .as_ref()
            .and_then(|(_, from)| from.clone()),
        merge_slashes: draft.merge_slashes.unwrap_or(true),
        underscores_in_headers: draft.underscores_in_headers.unwrap_or(false),
        ignore_invalid_headers: draft.ignore_invalid_headers.unwrap_or(true),
        chunked_transfer_encoding: draft.chunked_transfer_encoding.unwrap_or(true),
    };
    Reply {
        core,
        client_body: ClientBody {
            buffer_size: draft
                .client_body_buffer_size
                .unwrap_or(client_body_defaults.buffer_size),
            temp_path: client_body_temp_path,
            temp_levels: client_body_temp_levels,
        },
        gzip: super::Gzip {
            on: draft.gzip_on.unwrap_or(false),
            gunzip: draft.gunzip.unwrap_or(false),
            level: draft.gzip_level.unwrap_or(1),
            min_length: draft.gzip_min.unwrap_or(20),
            types,
            vary: draft.gzip_vary.unwrap_or(false),
            http_version: draft.gzip_http.unwrap_or(11),
            proxied_any: draft.gzip_proxied.unwrap_or(false),
            disable: draft.gzip_disable.clone(),
        },
        gzip_static: draft.gzip_static.unwrap_or(GzipStatic::Off),
        expires: draft.expires.unwrap_or(Expires::Off),
        max_ranges: draft.max_ranges.unwrap_or(u32::MAX),
        limit_rate: draft.limit_rate.unwrap_or(0),
        limit_rate_after: draft.limit_rate_after.unwrap_or(0),
        headers: effective_headers(draft),
        trailers: effective_trailers(draft),
        keepalive_timeout: draft
            .keepalive_timeout
            .unwrap_or_else(|| Duration::from_secs(75)),
        keepalive_requests: draft.keepalive_requests.unwrap_or(1000),
        slice: draft.slice.unwrap_or(0),
        body: finish_body(body),
        types: draft.types.clone(),
        access_logs: draft.access_logs.clone().unwrap_or_default(),
        error_log: draft.error_log.clone(),
    }
}

fn seal_reply(mut reply: Reply, files: Option<&Files>, kind: &LocationKind) -> Reply {
    if let Some(files) = files {
        reply.body.jail = Some(BodyJail {
            base: files.base.clone(),
            kind: kind.clone(),
        });
    }
    reply
}

fn is_reply_directive(name: &str) -> bool {
    matches!(
        name,
        "gzip"
            | "gzip_comp_level"
            | "gzip_min_length"
            | "gzip_types"
            | "gzip_vary"
            | "gzip_http_version"
            | "gzip_proxied"
            | "gzip_disable"
            | "gzip_static"
            | "gunzip"
            | "expires"
            | "max_ranges"
            | "limit_rate"
            | "limit_rate_after"
            | "add_header"
            | "add_header_inherit"
            | "add_trailer"
            | "add_trailer_inherit"
            | "keepalive_timeout"
            | "keepalive_requests"
            | "slice"
            | "server_tokens"
            | "etag"
            | "if_modified_since"
            | "absolute_redirect"
            | "port_in_redirect"
            | "server_name_in_redirect"
            | "recursive_error_pages"
            | "disable_symlinks"
            | "chunked_transfer_encoding"
            | "client_body_buffer_size"
            | "client_body_temp_path"
    )
}

/// Ядровые директивы, допустимые только в http/server (как в nginx).
fn is_server_core_directive(name: &str) -> bool {
    matches!(
        name,
        "merge_slashes" | "underscores_in_headers" | "ignore_invalid_headers"
    )
}

/// Отметить, что директива задана на этом уровне; повтор — ошибка nginx.
fn set_core_bit(
    draft: &mut ReplyDraft,
    bit: u32,
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    if draft.core_set & bit != 0 {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    draft.core_set |= bit;
    Ok(())
}

fn apply_server_core(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
) -> Result<(), ConfigError> {
    let (bit, slot) = match name {
        "merge_slashes" => (&CORE_MERGE_SLASHES, 0),
        "underscores_in_headers" => (&CORE_UNDERSCORES_IN_HEADERS, 1),
        "ignore_invalid_headers" => (&CORE_IGNORE_INVALID_HEADERS, 2),
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    };
    let value = on_off(args, placed, name)?;
    set_core_bit(draft, *bit, placed, name)?;
    match slot {
        0 => draft.merge_slashes = Some(value),
        1 => draft.underscores_in_headers = Some(value),
        _ => draft.ignore_invalid_headers = Some(value),
    }
    Ok(())
}

fn parse_disable_symlinks(
    args: &[String],
    placed: &Placed,
) -> Result<(DisableSymlinks, Option<PathBuf>), ConfigError> {
    let Some(first) = args.first() else {
        return Err(placed.invalid("disable_symlinks: off | on | if_not_owner [from=part]"));
    };
    let mode = match first.as_str() {
        "off" => DisableSymlinks::Off,
        "on" => DisableSymlinks::On,
        "if_not_owner" => DisableSymlinks::IfNotOwner,
        other => {
            return Err(placed.invalid(format!(
                "disable_symlinks: off, on или if_not_owner (получено {other:?})"
            )))
        }
    };
    if mode == DisableSymlinks::Off && args.len() != 1 {
        return Err(placed.invalid("disable_symlinks: from= несовместим с off"));
    }
    let from = match args.get(1) {
        Some(spec) => {
            let Some(part) = spec.strip_prefix("from=") else {
                return Err(placed.invalid("disable_symlinks: второй аргумент только from=part"));
            };
            if part.is_empty() {
                return Err(placed.invalid("disable_symlinks: from= пуст"));
            }
            if part.contains('\0') {
                return Err(placed.invalid("disable_symlinks: NUL в from="));
            }
            if part.contains('$') {
                return Err(placed.invalid(
                    "disable_symlinks: from= с переменными не поддерживается (нужен литеральный путь)",
                ));
            }
            Some(PathBuf::from(part))
        }
        None => None,
    };
    if args.len() > 2 {
        return Err(placed.invalid("disable_symlinks: off | on | if_not_owner [from=part]"));
    }
    if mode == DisableSymlinks::IfNotOwner && !cfg!(unix) {
        return Err(placed.invalid(
            "disable_symlinks if_not_owner: на Windows владелец символической ссылки недоступен; используйте off или on",
        ));
    }
    Ok((mode, from))
}

fn apply_reply(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
    known: &HashSet<String>,
    base: &Path,
) -> Result<(), ConfigError> {
    match name {
        "server_tokens" => {
            let value = one_string(args, placed)?;
            let parsed = match value.as_str() {
                "on" => ServerTokens::On,
                "off" => ServerTokens::Off,
                "build" => ServerTokens::Build,
                other => {
                    return Err(placed.invalid(format!(
                        "server_tokens: on, off или build (произвольная строка {other:?} не поддерживается)"
                    )))
                }
            };
            set_core_bit(draft, CORE_SERVER_TOKENS, placed, name)?;
            draft.server_tokens = Some(parsed);
        }
        "etag" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_ETAG, placed, name)?;
            draft.etag = Some(value);
        }
        "if_modified_since" => {
            let value = one_string(args, placed)?;
            let parsed = match value.as_str() {
                "off" => IfModifiedSince::Off,
                "exact" => IfModifiedSince::Exact,
                "before" => IfModifiedSince::Before,
                _ => return Err(placed.invalid("if_modified_since: off, exact или before")),
            };
            set_core_bit(draft, CORE_IF_MODIFIED_SINCE, placed, name)?;
            draft.if_modified_since = Some(parsed);
        }
        "absolute_redirect" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_ABSOLUTE_REDIRECT, placed, name)?;
            draft.absolute_redirect = Some(value);
        }
        "port_in_redirect" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_PORT_IN_REDIRECT, placed, name)?;
            draft.port_in_redirect = Some(value);
        }
        "server_name_in_redirect" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_SERVER_NAME_IN_REDIRECT, placed, name)?;
            draft.server_name_in_redirect = Some(value);
        }
        "recursive_error_pages" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_RECURSIVE_ERROR_PAGES, placed, name)?;
            draft.recursive_error_pages = Some(value);
        }
        "disable_symlinks" => {
            let parsed = parse_disable_symlinks(args, placed)?;
            set_core_bit(draft, CORE_DISABLE_SYMLINKS, placed, name)?;
            draft.disable_symlinks = Some(parsed);
        }
        "chunked_transfer_encoding" => {
            let value = on_off(args, placed, name)?;
            set_core_bit(draft, CORE_CHUNKED_TRANSFER_ENCODING, placed, name)?;
            draft.chunked_transfer_encoding = Some(value);
        }
        "client_body_buffer_size" => {
            if draft.client_body_seen & 1 != 0 {
                return Err(placed.invalid("client_body_buffer_size повторяется"));
            }
            let [text] = args else {
                return Err(placed.invalid("client_body_buffer_size: один размер"));
            };
            let value = parse_size(text).map_err(|_| {
                placed.invalid(format!("client_body_buffer_size: не размер ({text})"))
            })?;
            let size = usize::try_from(value)
                .map_err(|_| placed.invalid("client_body_buffer_size: слишком большой размер"))?;
            draft.client_body_buffer_size = Some(size);
            draft.client_body_seen |= 1;
        }
        "client_body_temp_path" => {
            if draft.client_body_seen & 2 != 0 {
                return Err(placed.invalid("client_body_temp_path повторяется"));
            }
            if args.is_empty() || args.len() > 4 {
                return Err(placed
                    .invalid("client_body_temp_path: путь и до трёх уровней каталогов (1..3)"));
            }
            reject_var_path(&args[0], placed, name)?;
            let path = config_file(base, &args[0], placed, name)?;
            let mut levels = Vec::new();
            for level in &args[1..] {
                if level.is_empty() || !level.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(placed
                        .invalid(format!("client_body_temp_path: неверный уровень ({level})")));
                }
                let value = parse_u32(level).map_err(|_| {
                    placed.invalid(format!("client_body_temp_path: неверный уровень ({level})"))
                })?;
                if !(1..=3).contains(&value) {
                    return Err(placed
                        .invalid(format!("client_body_temp_path: уровень вне 1..3 ({level})")));
                }
                levels.push(value as usize);
            }
            draft.client_body_temp_path = Some((path, levels));
            draft.client_body_seen |= 2;
        }
        "gzip" => draft.gzip_on = Some(on_off(args, placed, name)?),
        "gzip_comp_level" => {
            let level = one_u32(args, placed)?;
            if !(1..=9).contains(&level) {
                return Err(placed.invalid("gzip_comp_level вне диапазона"));
            }
            draft.gzip_level = Some(level);
        }
        "gzip_min_length" => draft.gzip_min = Some(one_size(args, placed)?),
        "gzip_types" => draft.gzip_types = Some(mime_list(args, placed)?),
        "gzip_vary" => draft.gzip_vary = Some(on_off(args, placed, name)?),
        "gzip_http_version" => {
            let value = one_string(args, placed)?;
            draft.gzip_http = Some(match value.as_str() {
                "1.0" => 10,
                "1.1" => 11,
                _ => return Err(placed.invalid("gzip_http_version: 1.0 или 1.1")),
            });
        }
        "gzip_proxied" => {
            let value = one_string(args, placed)?;
            draft.gzip_proxied = Some(match value.as_str() {
                "off" => false,
                "any" => true,
                _ => return Err(placed.invalid("gzip_proxied: ещё не принимается")),
            });
        }
        "gzip_disable" => {
            if args.is_empty() {
                return Err(placed.invalid("gzip_disable пуст"));
            }
            for arg in args {
                draft
                    .gzip_disable
                    .push(compile_regex(arg, false).map_err(|err| placed.wrap(err))?);
            }
        }
        "gzip_static" => {
            let value = one_string(args, placed)?;
            draft.gzip_static = Some(match value.as_str() {
                "off" => GzipStatic::Off,
                "on" => GzipStatic::On,
                "always" => GzipStatic::Always,
                _ => return Err(placed.invalid("gzip_static: on, off или always")),
            });
        }
        "gunzip" => {
            if draft.gunzip_local {
                return Err(placed.invalid("gunzip повторяется"));
            }
            draft.gunzip = Some(on_off(args, placed, name)?);
            draft.gunzip_local = true;
        }
        "expires" => {
            if draft.expires_local {
                return Err(placed.invalid("expires повторяется"));
            }
            draft.expires = Some(parse_expires(args, placed)?);
            draft.expires_local = true;
        }
        "max_ranges" => draft.max_ranges = Some(one_u32(args, placed)?),
        "limit_rate" => draft.limit_rate = Some(one_size(args, placed)?),
        "limit_rate_after" => draft.limit_rate_after = Some(one_size(args, placed)?),
        "add_header" => draft
            .own_headers
            .push(parse_add_header(args, placed, known)?),
        "add_header_inherit" => {
            if draft.headers_inherit_local {
                return Err(placed.invalid("add_header_inherit повторяется"));
            }
            let value = one_string(args, placed)?;
            draft.headers_inherit = match value.as_str() {
                "on" => HeaderInherit::On,
                "off" => HeaderInherit::Off,
                "merge" => HeaderInherit::Merge,
                _ => return Err(placed.invalid("add_header_inherit: on, off или merge")),
            };
            draft.headers_inherit_local = true;
        }
        "add_trailer" => draft
            .own_trailers
            .push(parse_add_trailer(args, placed, known)?),
        "add_trailer_inherit" => {
            if draft.trailers_inherit_local {
                return Err(placed.invalid("add_trailer_inherit повторяется"));
            }
            let value = one_string(args, placed)?;
            draft.trailers_inherit = match value.as_str() {
                "on" => HeaderInherit::On,
                "off" => HeaderInherit::Off,
                "merge" => HeaderInherit::Merge,
                _ => return Err(placed.invalid("add_trailer_inherit: on, off или merge")),
            };
            draft.trailers_inherit_local = true;
        }
        "keepalive_timeout" => {
            if args.len() != 1 {
                return Err(placed.invalid("keepalive_timeout: одно значение"));
            }
            let value = one_time(args, placed)?;
            draft.keepalive_timeout = Some(if value.is_zero() {
                value
            } else {
                check_duration("keepalive_timeout", value).map_err(|err| placed.wrap(err))?
            });
        }
        "keepalive_requests" => {
            let value = one_u32(args, placed)?;
            if value == 0 {
                return Err(placed.invalid("keepalive_requests вне диапазона"));
            }
            draft.keepalive_requests = Some(value);
        }
        "slice" => {
            draft.slice = Some(one_size(args, placed)?);
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

fn parse_expires(args: &[String], placed: &Placed) -> Result<Expires, ConfigError> {
    match args {
        [value] => match value.as_str() {
            "off" => Ok(Expires::Off),
            "epoch" => Ok(Expires::Epoch),
            "max" => Ok(Expires::Max),
            _ => parse_expires_value(value, false, placed),
        },
        [modified, value] if modified == "modified" => parse_expires_value(value, true, placed),
        _ => Err(placed.invalid("expires: [modified] time | epoch | max | off")),
    }
}

fn parse_expires_value(
    value: &str,
    modified: bool,
    placed: &Placed,
) -> Result<Expires, ConfigError> {
    if let Some(rest) = value.strip_prefix('@') {
        if modified {
            return Err(placed.invalid("expires: @ нельзя использовать с modified"));
        }
        let secs = parse_expires_seconds(rest)
            .ok_or_else(|| placed.invalid(format!("expires: не время ({value})")))?;
        if secs > 24 * 60 * 60 {
            return Err(placed.invalid("expires: @ время больше 24h"));
        }
        return Ok(Expires::Daily(secs));
    }
    let (negative, rest) = match value.as_bytes().first() {
        Some(b'+') => (false, &value[1..]),
        Some(b'-') => (true, &value[1..]),
        _ => (false, value),
    };
    let secs = parse_expires_seconds(rest)
        .ok_or_else(|| placed.invalid(format!("expires: не время ({value})")))?;
    let signed = if negative {
        secs.checked_neg()
            .ok_or_else(|| placed.invalid("expires: переполнение времени"))?
    } else {
        secs
    };
    Ok(if modified {
        Expires::Modified(signed)
    } else {
        Expires::Access(signed)
    })
}

/// `ngx_parse_time(..., 1)` для `expires`: последовательность чисел с единицами
/// `y M w d h m s` в этом порядке; хвост без единицы — секунды. Как и в nginx,
/// единица без предшествующего числа допустима (`h30m` == 30m), а `ms` — нет.
fn parse_expires_seconds(text: &str) -> Option<i64> {
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut value = 0i64;
    let mut total = 0i64;
    let mut step = 0u8;
    let mut digit = false;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte.is_ascii_digit() {
            digit = true;
            value = value.checked_mul(10)?.checked_add(i64::from(byte - b'0'))?;
            index += 1;
            continue;
        }
        if byte == b'm' && bytes.get(index + 1) == Some(&b's') {
            return None;
        }
        let (rank, scale): (u8, i64) = match byte {
            b'y' => (1, 365 * 24 * 60 * 60),
            b'M' => (2, 30 * 24 * 60 * 60),
            b'w' => (3, 7 * 24 * 60 * 60),
            b'd' => (4, 24 * 60 * 60),
            b'h' => (5, 60 * 60),
            b'm' => (6, 60),
            b's' => (7, 1),
            _ => return None,
        };
        if step >= rank {
            return None;
        }
        step = rank;
        total = total.checked_add(value.checked_mul(scale)?)?;
        value = 0;
        index += 1;
    }
    if !digit {
        return None;
    }
    total.checked_add(value)
}

fn on_off(args: &[String], placed: &Placed, name: &str) -> Result<bool, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "on" => Ok(true),
        "off" => Ok(false),
        _ => Err(placed.invalid(format!("{name}: on или off"))),
    }
}

fn mime_list(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("gzip_types пуст"));
    }
    let mut out = Vec::new();
    for arg in args {
        let base = arg
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.is_empty()
            || !base.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+')
            })
        {
            return Err(placed.invalid("gzip_types"));
        }
        if !out.iter().any(|item| item == &base) {
            out.push(base);
        }
    }
    if !out.iter().any(|item| item == "text/html") {
        out.push("text/html".to_string());
    }
    Ok(out)
}

/// Применить блок `types { ... }` к черновику уровня (http/server/location).
///
/// `include` внутри блока парсер раскрывает заранее; если включённый файл сам
/// оборачивает записи в `types { ... }`, такой вложенный блок разворачиваем
/// (типичный `include mime.types;` внутри `types { ... }`). Записи добавляются
/// к унаследованной таблице, совпавшее расширение (без учёта регистра)
/// переопределяется; несколько блоков на одном уровне накапливаются.
/// Строка блока: MIME-тип, затем одно или несколько расширений без ведущей
/// точки (`text/html html htm;`).
fn apply_types_block(body: &[Stmt], draft: &mut ReplyDraft) -> Result<(), ConfigError> {
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } => {
                apply_type_entry(name, args, &placed, draft)?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "types" => {
                if !args.is_empty() {
                    return Err(placed.invalid("у types нет аргументов"));
                }
                apply_types_block(body, draft)?;
            }
            other => return Err(reject(other)),
        }
    }
    Ok(())
}

fn apply_type_entry(
    mime: &str,
    extensions: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
) -> Result<(), ConfigError> {
    if !valid_mime(mime) {
        return Err(placed.invalid(format!("types: недопустимый MIME-тип {mime:?}")));
    }
    if extensions.is_empty() {
        return Err(placed.invalid(format!("types: у MIME-типа {mime} нет расширений")));
    }
    for ext in extensions {
        if ext.is_empty() {
            return Err(placed.invalid("types: пустое расширение"));
        }
        if ext.starts_with('.') {
            return Err(
                placed.invalid(format!("types: расширение {ext} пишется без ведущей точки"))
            );
        }
        if !valid_extension(ext) {
            return Err(placed.invalid(format!("types: недопустимое расширение {ext:?}")));
        }
    }
    let map = Arc::make_mut(&mut draft.types.map);
    for ext in extensions {
        map.insert(ext.to_ascii_lowercase(), mime.to_string());
    }
    Ok(())
}

/// Расширение — одно слово без ведущей точки; регистр приводится к нижнему
/// при записи в таблицу, поэтому `HTML` и `html` в конфиге равноправны.
fn valid_extension(ext: &str) -> bool {
    ext.bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'+'))
}

fn mime_token(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte))
}

/// MIME-значение: `type/subtype`; у `default_type` допустимы параметры после
/// `;` (например, `"text/plain; charset=utf-8"`). Пробелы вокруг `;` можно.
fn valid_mime(text: &str) -> bool {
    let mut parts = text.split(';');
    let base = parts.next().unwrap_or("").trim();
    let Some((kind, subtype)) = base.split_once('/') else {
        return false;
    };
    if !mime_token(kind) || !mime_token(subtype) {
        return false;
    }
    parts.all(|param| {
        let param = param.trim();
        !param.is_empty() && !param.bytes().any(|byte| byte.is_ascii_control())
    })
}

fn apply_default_type(
    args: &[String],
    placed: &Placed,
    draft: &mut ReplyDraft,
) -> Result<(), ConfigError> {
    let [value] = args else {
        return Err(placed.invalid("default_type: один MIME-тип"));
    };
    if !valid_mime(value) {
        return Err(placed.invalid(format!("default_type: недопустимый MIME-тип {value:?}")));
    }
    draft.types.default_type = Some(value.clone());
    Ok(())
}

fn parse_add_header(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<AddHeader, ConfigError> {
    parse_add_field("add_header", args, placed, known)
}

fn parse_add_trailer(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<AddHeader, ConfigError> {
    parse_add_field("add_trailer", args, placed, known)
}

fn parse_add_field(
    kind: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<AddHeader, ConfigError> {
    let always = match args {
        [_, _] => false,
        [_, _, flag] if flag == "always" => true,
        _ => return Err(placed.invalid(format!("{kind}: имя и значение"))),
    };
    let name = &args[0];
    let value = &args[1];
    if name.contains('$') {
        return Err(placed.invalid(format!("{kind}: ещё не принимается")));
    }
    if name.bytes().any(bad_header_byte) || value.bytes().any(bad_header_byte) {
        return Err(placed.invalid(format!("{kind}: перевод строки")));
    }
    if !header_token(name) {
        return Err(placed.invalid(format!("{kind}: имя")));
    }
    let value = vars::parse_template(value, false, known)
        .map_err(|err| placed.invalid(format!("{kind}: {err}")))?;
    Ok(AddHeader {
        name: name.clone(),
        value,
        always,
    })
}

fn bad_header_byte(byte: u8) -> bool {
    matches!(byte, b'\r' | b'\n' | 0)
}

#[derive(Clone)]
struct AccessDraft {
    rules: Vec<Rule>,
    rules_here: bool,
    satisfy: Option<Satisfy>,
    realm: Option<BasicChoice>,
    user_file: Option<PathBuf>,
    auth_request: Option<AuthChoice>,
    auth_request_sets: Vec<AuthSet>,
    auth_sets_here: bool,
    trusted: Vec<crate::access::Net>,
    trusted_here: bool,
    real_header: Option<RealHeader>,
    real_recursive: Option<bool>,
    conn: Vec<DraftConn>,
    conn_here: bool,
    req: Vec<DraftReq>,
    req_here: bool,
    conn_status: Option<u16>,
    conn_dry: Option<bool>,
    conn_log: Option<access::LogLevel>,
    req_status: Option<u16>,
    req_dry: Option<bool>,
    req_log: Option<access::LogLevel>,
    /// Скалярные limit-директивы, уже заданные на этом уровне (nginx
    /// отвергает их повтор как duplicate). Сбрасывается в дочернем блоке.
    seen_limit_scalars: Vec<String>,
    limit_except: Option<LimitExceptDraft>,
    internal: bool,
}

#[derive(Clone)]
struct LimitExceptDraft {
    methods: access::MethodMask,
    rules: Vec<Rule>,
    rules_here: bool,
    realm: Option<BasicChoice>,
    user_file: Option<PathBuf>,
}

#[derive(Clone)]
enum BasicChoice {
    Off,
    Realm(String),
}

#[derive(Clone)]
enum AuthChoice {
    Off,
    Uri(String),
}

#[derive(Clone)]
struct DraftConn {
    name: String,
    limit: u64,
}

#[derive(Clone)]
struct DraftReq {
    name: String,
    burst: u32,
    nodelay: bool,
    delay: u32,
}

fn fresh_access() -> AccessDraft {
    AccessDraft {
        rules: Vec::new(),
        rules_here: false,
        satisfy: None,
        realm: None,
        user_file: None,
        auth_request: None,
        auth_request_sets: Vec::new(),
        auth_sets_here: false,
        trusted: Vec::new(),
        trusted_here: false,
        real_header: None,
        real_recursive: None,
        conn: Vec::new(),
        conn_here: false,
        req: Vec::new(),
        req_here: false,
        conn_status: None,
        conn_dry: None,
        conn_log: None,
        req_status: None,
        req_dry: None,
        req_log: None,
        seen_limit_scalars: Vec::new(),
        limit_except: None,
        internal: false,
    }
}

fn child_access(parent: &AccessDraft) -> AccessDraft {
    let mut child = parent.clone();
    child.rules_here = false;
    child.trusted_here = false;
    child.conn_here = false;
    child.req_here = false;
    child.seen_limit_scalars.clear();
    // Собственный список auth_request_set начинает новую область: первая
    // директива на уровне очистит унаследованный список, а без неё он
    // останется прежним (merge_ptr_value в nginx).
    child.auth_sets_here = false;
    // limit_except и internal — директивы только location; вложенным
    // http/server/location они не передаются.
    child.limit_except = None;
    child.internal = false;
    child
}

fn finish_access(draft: &AccessDraft, zones: &Zones) -> Result<Access, ConfigError> {
    let users = if let Some(path) = &draft.user_file {
        Some(Arc::new(
            access::load_users(path).map_err(ConfigError::Invalid)?,
        ))
    } else {
        None
    };
    let basic = match &draft.realm {
        Some(BasicChoice::Realm(realm)) => {
            let users = users.clone().ok_or_else(|| {
                ConfigError::Invalid("auth_basic без auth_basic_user_file".into())
            })?;
            Some(BasicAuth {
                realm: realm.clone(),
                users,
            })
        }
        Some(BasicChoice::Off) | None => None,
    };
    let limit_except = match &draft.limit_except {
        None => None,
        Some(limit) => {
            // Вложенный блок наследует `auth_basic` и `auth_basic_user_file`
            // по отдельности, как два независимых merge в nginx.
            let inner_users = if let Some(path) = &limit.user_file {
                Some(Arc::new(
                    access::load_users(path).map_err(ConfigError::Invalid)?,
                ))
            } else {
                users.clone()
            };
            let inner_basic = match &limit.realm {
                Some(BasicChoice::Realm(realm)) => {
                    let inner_users = inner_users.ok_or_else(|| {
                        ConfigError::Invalid(
                            "limit_except: auth_basic без auth_basic_user_file".into(),
                        )
                    })?;
                    Some(BasicAuth {
                        realm: realm.clone(),
                        users: inner_users,
                    })
                }
                Some(BasicChoice::Off) => None,
                None => match &basic {
                    Some(parent) => {
                        let users = inner_users.unwrap_or_else(|| parent.users.clone());
                        Some(BasicAuth {
                            realm: parent.realm.clone(),
                            users,
                        })
                    }
                    None => None,
                },
            };
            let rules = if limit.rules_here {
                limit.rules.clone()
            } else {
                draft.rules.clone()
            };
            Some(LimitExcept {
                methods: limit.methods,
                rules,
                basic: inner_basic,
            })
        }
    };
    let auth_request = match &draft.auth_request {
        Some(AuthChoice::Uri(uri)) => Some(uri.clone()),
        Some(AuthChoice::Off) | None => None,
    };
    let mut conn = Vec::new();
    for item in &draft.conn {
        let zone = zones
            .conn(&item.name)
            .ok_or_else(|| ConfigError::Invalid(format!("нет zone {}", item.name)))?;
        conn.push(ConnLimit {
            zone,
            limit: item.limit,
        });
    }
    let mut req = Vec::new();
    for item in &draft.req {
        let zone = zones
            .req(&item.name)
            .ok_or_else(|| ConfigError::Invalid(format!("нет zone {}", item.name)))?;
        req.push(ReqLimit {
            zone,
            burst: item.burst,
            nodelay: item.nodelay,
            delay: item.delay,
        });
    }
    Ok(Access {
        rules: draft.rules.clone(),
        satisfy: draft.satisfy.unwrap_or(Satisfy::All),
        basic,
        auth_request,
        auth_request_sets: draft.auth_request_sets.clone(),
        real_ip: RealIp {
            from: draft.trusted.clone(),
            header: draft.real_header.unwrap_or(RealHeader::XRealIp),
            recursive: draft.real_recursive.unwrap_or(false),
        },
        conn,
        req,
        conn_status: draft.conn_status.unwrap_or(503),
        conn_dry_run: draft.conn_dry.unwrap_or(false),
        conn_log_level: draft.conn_log.unwrap_or_default(),
        req_status: draft.req_status.unwrap_or(503),
        req_dry_run: draft.req_dry.unwrap_or(false),
        req_log_level: draft.req_log.unwrap_or_default(),
        limit_except,
        internal: draft.internal,
    })
}

fn is_access_directive(name: &str) -> bool {
    matches!(
        name,
        "allow"
            | "deny"
            | "satisfy"
            | "auth_basic"
            | "auth_basic_user_file"
            | "auth_request"
            | "auth_request_set"
            | "real_ip_header"
            | "real_ip_recursive"
            | "set_real_ip_from"
            | "limit_conn"
            | "limit_conn_status"
            | "limit_conn_dry_run"
            | "limit_conn_log_level"
            | "limit_req"
            | "limit_req_status"
            | "limit_req_dry_run"
            | "limit_req_log_level"
            | "proxy_protocol"
    )
}

/// Разбор location-only блока `limit_except`. Внутри допустимы только
/// allow/deny/auth_basic/auth_basic_user_file; пустой список методов,
/// неизвестные методы, `all` и повторный блок в том же location отвергаются.
/// Повтор метода в списке безвреден и допустим, как в nginx.
fn apply_limit_except(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    base: &Path,
    draft: &mut AccessDraft,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<(), ConfigError> {
    if draft.limit_except.is_some() {
        return Err(placed.invalid("limit_except повторяется"));
    }
    if args.is_empty() {
        return Err(placed.invalid("limit_except: нужен хотя бы один метод"));
    }
    let mut methods = access::MethodMask::default();
    for arg in args {
        if !methods.insert_config(arg) {
            return Err(placed.invalid(format!("limit_except: неизвестный метод {arg}")));
        }
    }
    methods.finish_config();

    let mut inner = fresh_access();
    for stmt in body {
        let here = place_of(stmt);
        let (name, inner_args) = match stmt {
            Stmt::Dir { name, args, .. } => (name.as_str(), args.as_slice()),
            Stmt::Block { name, .. } => {
                return Err(here.invalid(format!("limit_except: блок {name} не принимается")));
            }
        };
        match name {
            "allow" | "deny" | "auth_basic" | "auth_basic_user_file" => {
                apply_access(name, inner_args, &here, base, &mut inner, known, owners)?;
            }
            _ => {
                return Err(here.invalid(format!("limit_except: директива {name} не принимается")));
            }
        }
    }
    draft.limit_except = Some(LimitExceptDraft {
        methods,
        rules: inner.rules,
        rules_here: inner.rules_here,
        realm: inner.realm,
        user_file: inner.user_file,
    });
    Ok(())
}

fn apply_access(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    draft: &mut AccessDraft,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<(), ConfigError> {
    match name {
        "allow" | "deny" => push_rule(name == "allow", args, placed, draft)?,
        "satisfy" => {
            let value = one_string(args, placed)?;
            draft.satisfy = Some(match value.as_str() {
                "all" => Satisfy::All,
                "any" => Satisfy::Any,
                _ => return Err(placed.invalid("satisfy: all или any")),
            });
        }
        "auth_basic" => {
            let value = one_string(args, placed)?;
            draft.realm = Some(if value == "off" {
                BasicChoice::Off
            } else if access::realm_ok(&value) {
                BasicChoice::Realm(value)
            } else {
                return Err(placed.invalid("auth_basic: перевод строки"));
            });
        }
        "auth_basic_user_file" => {
            let path = config_file(base, &one_string(args, placed)?, placed, name)?;
            draft.user_file = Some(path);
        }
        "auth_request" => {
            let value = one_string(args, placed)?;
            draft.auth_request = Some(if value == "off" {
                AuthChoice::Off
            } else if value.contains('$') {
                return Err(placed.invalid("auth_request: ещё не принимается"));
            } else if !value.starts_with('/')
                || value
                    .bytes()
                    .any(|byte| matches!(byte, b'\r' | b'\n' | 0 | b' '))
            {
                return Err(placed.invalid("auth_request: uri"));
            } else {
                AuthChoice::Uri(value)
            });
        }
        "auth_request_set" => {
            let set = parse_auth_request_set(args, placed, known, owners)?;
            if !draft.auth_sets_here {
                draft.auth_request_sets.clear();
                draft.auth_sets_here = true;
            }
            draft.auth_request_sets.push(set);
        }
        "proxy_protocol" => {
            return Err(placed.invalid(format!("{name}: ещё не принимается")));
        }
        "real_ip_header" => {
            let value = one_string(args, placed)?;
            draft.real_header = Some(match value.as_str() {
                "X-Real-IP" => RealHeader::XRealIp,
                "X-Forwarded-For" => RealHeader::XForwardedFor,
                "proxy_protocol" => RealHeader::ProxyProtocol,
                _ => {
                    return Err(placed
                        .invalid("real_ip_header: X-Real-IP, X-Forwarded-For или proxy_protocol"))
                }
            });
        }
        "real_ip_recursive" => draft.real_recursive = Some(on_off(args, placed, name)?),
        "set_real_ip_from" => push_trusted(args, placed, draft)?,
        "limit_conn" => push_conn(args, placed, draft)?,
        "limit_conn_status" => {
            access_scalar_once(draft, name, placed)?;
            draft.conn_status = Some(limit_status(args, placed, name)?);
        }
        "limit_conn_dry_run" => {
            access_scalar_once(draft, name, placed)?;
            draft.conn_dry = Some(on_off(args, placed, name)?);
        }
        "limit_conn_log_level" => {
            access_scalar_once(draft, name, placed)?;
            draft.conn_log = Some(limit_log_level(args, placed, name)?);
        }
        "limit_req" => push_req(args, placed, draft)?,
        "limit_req_status" => {
            access_scalar_once(draft, name, placed)?;
            draft.req_status = Some(limit_status(args, placed, name)?);
        }
        "limit_req_dry_run" => {
            access_scalar_once(draft, name, placed)?;
            draft.req_dry = Some(on_off(args, placed, name)?);
        }
        "limit_req_log_level" => {
            access_scalar_once(draft, name, placed)?;
            draft.req_log = Some(limit_log_level(args, placed, name)?);
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

/// Отметить скалярную limit-директиву на текущем уровне; повтор в том же
/// блоке — duplicate, в дочернем контексте — обычное наследование/override.
fn access_scalar_once(
    draft: &mut AccessDraft,
    name: &str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if draft.seen_limit_scalars.iter().any(|seen| seen == name) {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    draft.seen_limit_scalars.push(name.to_string());
    Ok(())
}

fn push_rule(
    allow: bool,
    args: &[String],
    placed: &Placed,
    draft: &mut AccessDraft,
) -> Result<(), ConfigError> {
    let text = one_string(args, placed)?;
    if text.starts_with("unix:") {
        return Err(placed.invalid("unix: ещё не принимается"));
    }
    let target = if text == "all" {
        AccessTarget::All
    } else {
        AccessTarget::Net(
            access::parse_net(&text).map_err(|_| placed.invalid(format!("{text}: адрес")))?,
        )
    };
    if !draft.rules_here {
        draft.rules.clear();
        draft.rules_here = true;
    }
    draft.rules.push(Rule { allow, target });
    Ok(())
}

fn push_trusted(
    args: &[String],
    placed: &Placed,
    draft: &mut AccessDraft,
) -> Result<(), ConfigError> {
    let text = one_string(args, placed)?;
    if text.starts_with("unix:") {
        return Err(placed.invalid("unix: ещё не принимается"));
    }
    let net = access::parse_net(&text).map_err(|_| placed.invalid("set_real_ip_from: адрес"))?;
    if !draft.trusted_here {
        draft.trusted.clear();
        draft.trusted_here = true;
    }
    draft.trusted.push(net);
    Ok(())
}

fn push_conn(args: &[String], placed: &Placed, draft: &mut AccessDraft) -> Result<(), ConfigError> {
    if args.len() != 2 || !zone_name(&args[0]) {
        return Err(placed.invalid("limit_conn: зона и число"));
    }
    let limit = parse_u32(&args[1]).map_err(|_| placed.invalid("limit_conn: число"))?;
    if limit == 0 {
        return Err(placed.invalid("limit_conn вне диапазона"));
    }
    if !draft.conn_here {
        draft.conn.clear();
        draft.conn_here = true;
    }
    draft.conn.push(DraftConn {
        name: args[0].clone(),
        limit: u64::from(limit),
    });
    Ok(())
}

fn push_req(args: &[String], placed: &Placed, draft: &mut AccessDraft) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("limit_req: zone"));
    }
    let mut name = None;
    let mut burst = 0u32;
    let mut nodelay = false;
    let mut delay = None;
    for arg in args {
        if let Some(zone) = arg.strip_prefix("zone=") {
            if name.is_some() || !zone_name(zone) {
                return Err(placed.invalid("limit_req: zone"));
            }
            name = Some(zone.to_string());
        } else if let Some(number) = arg.strip_prefix("burst=") {
            let value = parse_u32(number).map_err(|_| placed.invalid("limit_req: burst"))?;
            burst = value;
        } else if let Some(number) = arg.strip_prefix("delay=") {
            let value = parse_u32(number).map_err(|_| placed.invalid("limit_req: delay"))?;
            delay = Some(value);
        } else if arg == "nodelay" {
            nodelay = true;
        } else {
            return Err(placed.invalid("limit_req: ещё не принимается"));
        }
    }
    let Some(name) = name else {
        return Err(placed.invalid("limit_req: zone"));
    };
    if nodelay && delay.is_some() {
        return Err(placed.invalid("limit_req: nodelay и delay= несовместимы"));
    }
    if !draft.req_here {
        draft.req.clear();
        draft.req_here = true;
    }
    draft.req.push(DraftReq {
        name,
        burst,
        nodelay,
        delay: delay.unwrap_or(0),
    });
    Ok(())
}

fn limit_status(args: &[String], placed: &Placed, name: &str) -> Result<u16, ConfigError> {
    let value = one_u32(args, placed)?;
    if !(400..600).contains(&value) {
        return Err(placed.invalid(format!("{name}: код")));
    }
    Ok(value as u16)
}

fn zone_name(text: &str) -> bool {
    let mut chars = text.bytes();
    match chars.next() {
        Some(b'A'..=b'Z' | b'a'..=b'z' | b'_') => {}
        _ => return false,
    }
    chars.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

fn zone_key(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<vars::Template, ConfigError> {
    vars::parse_template(text, false, known).map_err(|err| placed.invalid(err))
}

fn zone_spec(text: &str, placed: &Placed) -> Result<(String, u64), ConfigError> {
    let Some(rest) = text.strip_prefix("zone=") else {
        return Err(placed.invalid("zone=имя:размер"));
    };
    let Some((name, size)) = rest.split_once(':') else {
        return Err(placed.invalid("zone=имя:размер"));
    };
    if !zone_name(name) {
        return Err(placed.invalid("имя zone"));
    }
    let size = parse_size(size).map_err(|_| placed.invalid("размер zone"))?;
    if size == 0 {
        return Err(placed.invalid("размер zone 0"));
    }
    Ok((name.to_string(), size))
}

fn conn_zone(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(vars::Template, String, u64), ConfigError> {
    if args.len() != 2 {
        return Err(placed.invalid("limit_conn_zone: ещё не принимается"));
    }
    let key = zone_key(&args[0], placed, known)?;
    let (name, size) = zone_spec(&args[1], placed)?;
    Ok((key, name, size))
}

fn req_zone(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(vars::Template, String, u64, i64), ConfigError> {
    if args.len() != 3 {
        return Err(placed.invalid("limit_req_zone: ещё не принимается"));
    }
    let key = zone_key(&args[0], placed, known)?;
    let (name, size) = zone_spec(&args[1], placed)?;
    let Some(rate) = args[2].strip_prefix("rate=") else {
        return Err(placed.invalid("limit_req_zone: rate"));
    };
    let rate = access::parse_rate(rate).map_err(|_| placed.invalid("limit_req_zone: rate"))?;
    Ok((key, name, size, rate))
}

/// Уровень журнала `limit_conn_log_level`/`limit_req_log_level`: набор
/// уровней nginx от debug до emerg.
fn limit_log_level(
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<access::LogLevel, ConfigError> {
    let value = one_string(args, placed)?;
    match value.as_str() {
        "info" => Ok(access::LogLevel::Info),
        "notice" => Ok(access::LogLevel::Notice),
        "warn" => Ok(access::LogLevel::Warn),
        "error" => Ok(access::LogLevel::Error),
        _ => Err(placed.invalid(format!("{name}: info, notice, warn или error"))),
    }
}

#[derive(Clone)]
struct Http2Draft {
    on: Option<bool>,
    max_concurrent_streams: Option<u32>,
    max_header_size: Option<u32>,
    max_field_size: Option<usize>,
    max_requests: Option<u32>,
    chunk_size: Option<usize>,
    idle_timeout: Option<Duration>,
    recv_timeout: Option<Duration>,
}

fn fresh_http2() -> Http2Draft {
    Http2Draft {
        on: None,
        max_concurrent_streams: None,
        max_header_size: None,
        max_field_size: None,
        max_requests: None,
        chunk_size: None,
        idle_timeout: None,
        recv_timeout: None,
    }
}

fn finish_http2(draft: &Http2Draft, listen_http2: bool) -> Result<super::Http2, ConfigError> {
    let on = match (listen_http2, draft.on) {
        (true, Some(false)) => {
            return Err(ConfigError::Invalid("http2 задан по-разному".into()));
        }
        (true, _) => true,
        (false, Some(value)) => value,
        (false, None) => false,
    };
    Ok(super::Http2 {
        on,
        max_concurrent_streams: draft.max_concurrent_streams.unwrap_or(128),
        max_header_size: draft.max_header_size.unwrap_or(16 * 1024),
        max_field_size: draft.max_field_size.unwrap_or(4 * 1024),
        max_requests: draft.max_requests.unwrap_or(1000),
        chunk_size: draft.chunk_size.unwrap_or(8 * 1024),
        idle_timeout: draft
            .idle_timeout
            .unwrap_or_else(|| Duration::from_secs(180)),
        recv_timeout: draft
            .recv_timeout
            .unwrap_or_else(|| Duration::from_secs(30)),
    })
}

fn is_http2_directive(name: &str) -> bool {
    matches!(
        name,
        "http2"
            | "http2_max_concurrent_streams"
            | "http2_max_header_size"
            | "http2_max_field_size"
            | "http2_max_requests"
            | "http2_chunk_size"
            | "http2_idle_timeout"
            | "http2_recv_timeout"
            | "http2_push"
            | "http2_push_preload"
            | "http2_max_concurrent_pushes"
    )
}

fn apply_http2(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut Http2Draft,
) -> Result<(), ConfigError> {
    match name {
        "http2" => draft.on = Some(on_off(args, placed, name)?),
        "http2_max_concurrent_streams" => {
            let value = one_u32(args, placed)?;
            draft.max_concurrent_streams =
                Some(in_range(name, value, 1, 65_535).map_err(|err| placed.wrap(err))?);
        }
        "http2_max_header_size" => {
            let value = one_size(args, placed)?;
            let value = in_range(name, value, 1024, 1024 * 1024).map_err(|err| placed.wrap(err))?;
            draft.max_header_size = Some(
                u32::try_from(value)
                    .map_err(|_| placed.invalid("http2_max_header_size вне диапазона"))?,
            );
        }
        "http2_max_field_size" => {
            let value = one_size(args, placed)?;
            let value = in_range(name, value, 1, 1024 * 1024).map_err(|err| placed.wrap(err))?;
            draft.max_field_size = Some(
                usize::try_from(value)
                    .map_err(|_| placed.invalid("http2_max_field_size вне диапазона"))?,
            );
        }
        "http2_max_requests" => {
            let value = one_u32(args, placed)?;
            if value == 0 {
                return Err(placed.invalid("http2_max_requests вне диапазона"));
            }
            draft.max_requests = Some(value);
        }
        "http2_chunk_size" => {
            let value = one_size(args, placed)?;
            let value = in_range(name, value, 1, 1024 * 1024).map_err(|err| placed.wrap(err))?;
            draft.chunk_size = Some(
                usize::try_from(value)
                    .map_err(|_| placed.invalid("http2_chunk_size вне диапазона"))?,
            );
        }
        "http2_idle_timeout" => {
            let value = one_time(args, placed)?;
            draft.idle_timeout = Some(check_duration(name, value).map_err(|err| placed.wrap(err))?);
        }
        "http2_recv_timeout" => {
            let value = one_time(args, placed)?;
            draft.recv_timeout = Some(check_duration(name, value).map_err(|err| placed.wrap(err))?);
        }
        "http2_push" => {
            if one_string(args, placed)? != "off" {
                return Err(placed.invalid("http2_push: ещё не принимается"));
            }
        }
        "http2_push_preload" => {
            if on_off(args, placed, name)? {
                return Err(placed.invalid("http2_push_preload: ещё не принимается"));
            }
        }
        "http2_max_concurrent_pushes" => {
            if one_u32(args, placed)? != 0 {
                return Err(placed.invalid("http2_max_concurrent_pushes: ещё не принимается"));
            }
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

#[derive(Clone)]
struct Http3Draft {
    on: Option<bool>,
    max_concurrent_streams: Option<u32>,
    handshake_timeout: Option<Duration>,
}

fn fresh_http3() -> Http3Draft {
    Http3Draft {
        on: None,
        max_concurrent_streams: None,
        handshake_timeout: None,
    }
}

fn child_http3(parent: &Http3Draft) -> Http3Draft {
    parent.clone()
}

fn finish_http3(draft: &Http3Draft, listen_quic: bool) -> super::Http3 {
    super::Http3 {
        on: listen_quic && draft.on.unwrap_or(false),
        max_concurrent_streams: draft.max_concurrent_streams.unwrap_or(128),
        handshake_timeout: draft
            .handshake_timeout
            .unwrap_or_else(|| Duration::from_secs(10)),
    }
}

fn is_http3_directive(name: &str) -> bool {
    matches!(
        name,
        "http3"
            | "http3_max_concurrent_streams"
            | "quic_handshake_timeout"
            | "http3_hq"
            | "quic_retry"
            | "quic_host_key"
            | "quic_active_connection_id_limit"
    )
}

fn apply_http3(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut Http3Draft,
) -> Result<(), ConfigError> {
    match name {
        "http3" => draft.on = Some(on_off(args, placed, name)?),
        "http3_max_concurrent_streams" => {
            let value = one_u32(args, placed)?;
            draft.max_concurrent_streams =
                Some(in_range(name, value, 1, 65_535).map_err(|err| placed.wrap(err))?);
        }
        "quic_handshake_timeout" => {
            let value = one_time(args, placed)?;
            draft.handshake_timeout =
                Some(check_duration(name, value).map_err(|err| placed.wrap(err))?);
        }
        "http3_hq" | "quic_retry" | "quic_host_key" | "quic_active_connection_id_limit" => {
            return Err(placed.invalid(format!("{name}: ещё не принимается")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

#[derive(Clone)]
struct StreamDraft {
    connect: Option<Duration>,
    connect_here: bool,
    session: Option<Duration>,
    session_here: bool,
    protocol: Option<Duration>,
    protocol_here: bool,
    next: Option<bool>,
    next_here: bool,
    preread: Option<bool>,
    preread_here: bool,
    /// `proxy_bind`: `None` — не задана (наследуется), `Some(None)` —
    /// явный `off`, `Some(Some(bind))` — литерал или шаблон локального адреса.
    bind: Option<Option<crate::proxy::ProxyBindSpec>>,
    bind_here: bool,
    bind_transparent: bool,
    /// `proxy_socket_keepalive` (по умолчанию off).
    socket_keepalive: Option<bool>,
    socket_keepalive_here: bool,
    /// `proxy_upload_rate` / `proxy_download_rate` (байт/с, 0 — без лимита).
    upload_rate: Option<u64>,
    upload_rate_here: bool,
    download_rate: Option<u64>,
    download_rate_here: bool,
    /// `proxy_half_close` (по умолчанию off).
    half_close: Option<bool>,
    half_close_here: bool,
    /// `proxy_requests`: `None` — директива не задана (на Virt это 0).
    proxy_requests: Option<u32>,
    proxy_requests_here: bool,
    /// `proxy_responses`: `None` — не задана и остаётся `None` на Virt.
    proxy_responses: Option<u32>,
    proxy_responses_here: bool,
    access: AccessDraft,
    /// Серверные `ssl_*` для `listen ... ssl`; локальные значения server
    /// перекрывают унаследованные из stream по каждой директиве отдельно.
    ssl: SslDraft,
    /// В этом server явно стояла хотя бы одна серверная ssl-директива.
    ssl_explicit: bool,
    /// `ssl_alpn` (stream/server); None — ALPN не предлагается.
    alpn: Option<Vec<Vec<u8>>>,
    alpn_here: bool,
    handshake_timeout: Option<Duration>,
    handshake_timeout_here: bool,
    /// Клиентский TLS для `proxy_ssl on` (stream/server).
    proxy_tls: StreamClientTlsDraft,
    /// `access_log` уровня stream/server: `None` — наследовать, `Some`
    /// замещает унаследованный набор целиком; пустой вектор — `off`.
    access_logs: Option<Vec<Arc<AccessLogSink>>>,
    /// Были ли уже директивы `access_log` именно на этом уровне.
    access_log_own: bool,
}

#[derive(Clone, Debug, Default)]
struct StreamClientTlsDraft {
    on: Option<bool>,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    crl: Option<PathBuf>,
    name: Option<String>,
    protocols: Option<(bool, bool)>,
    server_name: Option<bool>,
    session_reuse: Option<bool>,
    trusted_ca: Option<PathBuf>,
    verify: Option<bool>,
    ciphers: Option<crate::tls::CipherPolicy>,
    alpn: Option<Vec<Vec<u8>>>,
    /// `proxy_ssl_*`, уже заданные на этом уровне (duplicate error).
    seen: Vec<String>,
}

struct StreamListen {
    bind: BindAddr,
    proxy_protocol: bool,
    default_server: bool,
    ssl: bool,
}

struct StreamBuilt {
    listens: Vec<StreamListen>,
    virt: Virt,
    ssl: SslDraft,
    alpn: Option<Vec<Vec<u8>>>,
}

/// Один server на адресе с `listen ... ssl`: кандидат в сертификаты
/// SNI-resolver'а и его TLS-политика.
struct StreamTlsServer {
    names: Vec<String>,
    ssl: SslDraft,
    alpn: Option<Vec<Vec<u8>>>,
}

fn fresh_stream() -> StreamDraft {
    StreamDraft {
        connect: None,
        connect_here: false,
        session: None,
        session_here: false,
        protocol: None,
        protocol_here: false,
        next: None,
        next_here: false,
        preread: None,
        preread_here: false,
        bind: None,
        bind_here: false,
        bind_transparent: false,
        socket_keepalive: None,
        socket_keepalive_here: false,
        upload_rate: None,
        upload_rate_here: false,
        download_rate: None,
        download_rate_here: false,
        half_close: None,
        half_close_here: false,
        proxy_requests: None,
        proxy_requests_here: false,
        proxy_responses: None,
        proxy_responses_here: false,
        access: fresh_access(),
        ssl: SslDraft::default(),
        ssl_explicit: false,
        alpn: None,
        alpn_here: false,
        handshake_timeout: None,
        handshake_timeout_here: false,
        proxy_tls: StreamClientTlsDraft::default(),
        access_logs: None,
        access_log_own: false,
    }
}

fn child_stream(parent: &StreamDraft) -> StreamDraft {
    let mut child = parent.clone();
    child.connect_here = false;
    child.session_here = false;
    child.protocol_here = false;
    child.next_here = false;
    child.preread_here = false;
    child.bind_here = false;
    child.socket_keepalive_here = false;
    child.upload_rate_here = false;
    child.download_rate_here = false;
    child.half_close_here = false;
    child.proxy_requests_here = false;
    child.proxy_responses_here = false;
    child.access = child_access(&parent.access);
    child.ssl = SslDraft::default();
    child.ssl_explicit = false;
    child.alpn_here = false;
    child.handshake_timeout_here = false;
    child.proxy_tls.seen.clear();
    child.access_log_own = false;
    child
}

fn is_stream_directive(name: &str) -> bool {
    matches!(
        name,
        "stream"
            | "ssl_preread"
            | "proxy_timeout"
            | "proxy_protocol_timeout"
            | "ssl_handshake_timeout"
            | "ssl_alpn"
            | "proxy_ssl_alpn"
            | "proxy_bind"
            | "proxy_socket_keepalive"
            | "proxy_upload_rate"
            | "proxy_download_rate"
            | "proxy_half_close"
            | "proxy_requests"
            | "proxy_responses"
            | "geoip_country"
            | "geoip_city"
    ) || (is_ssl_directive(name) && name != "ssl_conf_command")
        || stream_unready(name)
}

/// Клиентские TLS-директивы stream-прокси. Часть из них сознательно
/// отвергается в `apply_stream_proxy_tls` (verify_depth, password_file, ...),
/// но должна попадать туда, а не в общий «неизвестно/не принимается».
fn stream_proxy_tls_directive(name: &str) -> bool {
    matches!(
        name,
        "proxy_ssl"
            | "proxy_ssl_certificate"
            | "proxy_ssl_certificate_key"
            | "proxy_ssl_crl"
            | "proxy_ssl_name"
            | "proxy_ssl_protocols"
            | "proxy_ssl_server_name"
            | "proxy_ssl_session_reuse"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify"
            | "proxy_ssl_ciphers"
            | "proxy_ssl_alpn"
            | "proxy_ssl_verify_depth"
            | "proxy_ssl_password_file"
            | "proxy_ssl_conf_command"
            | "proxy_ssl_certificate_cache"
            | "proxy_ssl_key_log"
    )
}

fn stream_unready(name: &str) -> bool {
    name == "ssl"
        || (name.starts_with("ssl_")
            && name != "ssl_preread"
            && name != "ssl_alpn"
            && name != "ssl_handshake_timeout"
            && !is_ssl_directive(name))
        || (name.starts_with("proxy_ssl_") && !stream_proxy_tls_directive(name))
        || matches!(
            name,
            "proxy_bind_dynamic"
                | "proxy_protocol"
                | "proxy_session_drop"
                | "resolver"
                | "resolver_timeout"
                | "geoip_org"
                | "geoip_proxy"
                | "geoip_proxy_recursive"
        )
}

fn apply_stream(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    limits: &mut Limits,
    draft: &mut StreamDraft,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    if stream_unready(name) {
        return Err(placed.invalid(format!("{name}: ещё не принимается")));
    }
    if is_ssl_directive(name) {
        return apply_ssl(name, args, placed, base, &mut draft.ssl);
    }
    if stream_proxy_tls_directive(name) {
        return apply_stream_proxy_tls(name, args, placed, base, limits, draft);
    }
    match name {
        "ssl_preread" => set_once(
            &mut draft.preread,
            &mut draft.preread_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_connect_timeout" => set_once(
            &mut draft.connect,
            &mut draft.connect_here,
            stream_proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_timeout" => set_once(
            &mut draft.session,
            &mut draft.session_here,
            stream_proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_protocol_timeout" => set_once(
            &mut draft.protocol,
            &mut draft.protocol_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_next_upstream" => set_once(
            &mut draft.next,
            &mut draft.next_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "ssl_handshake_timeout" => set_once(
            &mut draft.handshake_timeout,
            &mut draft.handshake_timeout_here,
            stream_handshake_timeout(name, args, placed)?,
            placed,
            name,
        ),
        "ssl_alpn" => {
            if draft.alpn_here {
                return Err(placed.invalid("ssl_alpn повторяется"));
            }
            draft.alpn_here = true;
            draft.alpn = Some(parse_alpn(name, args, placed)?);
            Ok(())
        }
        "proxy_bind" => {
            if draft.bind_here {
                return Err(placed.invalid("proxy_bind: директива уже задана"));
            }
            if args.is_empty() {
                return Err(placed.invalid("proxy_bind: адрес или off"));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid("proxy_bind: off без параметров"));
                }
                draft.bind = Some(None);
                draft.bind_transparent = false;
            } else {
                let transparent = bind_transparent_flag("proxy_bind", args, placed)?;
                draft.bind = Some(Some(parse_proxy_bind(&args[0], placed, known, true)?));
                draft.bind_transparent = transparent;
            }
            draft.bind_here = true;
            Ok(())
        }
        "proxy_socket_keepalive" => set_once(
            &mut draft.socket_keepalive,
            &mut draft.socket_keepalive_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_upload_rate" => set_once(
            &mut draft.upload_rate,
            &mut draft.upload_rate_here,
            stream_rate(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_download_rate" => set_once(
            &mut draft.download_rate,
            &mut draft.download_rate_here,
            stream_rate(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_half_close" => set_once(
            &mut draft.half_close,
            &mut draft.half_close_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_requests" => set_once(
            &mut draft.proxy_requests,
            &mut draft.proxy_requests_here,
            one_u32(args, placed)?,
            placed,
            name,
        ),
        "proxy_responses" => set_once(
            &mut draft.proxy_responses,
            &mut draft.proxy_responses_here,
            one_u32(args, placed)?,
            placed,
            name,
        ),
        _ => Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
}

/// `proxy_connect_timeout` / `proxy_timeout` — msec-слоты nginx
/// (`ngx_conf_set_msec_slot`): принимают `0` (таймер выключен), миллисекунды
/// и обычные единицы `parse_time`. Верхний предел 365 дней — защита таймера
/// от переполнения, а не ограничение nginx.
fn stream_proxy_time(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value > Duration::from_secs(365 * 24 * 3600) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

/// `proxy_upload_rate` / `proxy_download_rate` — статический размер
/// (`ngx_parse_size`): целые байты с суффиксами k/K, m/M, g/G; ноль
/// выключает лимит. Отрицательные значения, переменные и иные суффиксы
/// отвергаются.
fn stream_rate(name: &str, args: &[String], placed: &Placed) -> Result<u64, ConfigError> {
    let text = one_string(args, placed)?;
    if text.contains('$') {
        return Err(placed.invalid(format!("{name}: переменные в rate не принимаются ({text})")));
    }
    parse_stream_rate(&text).ok_or_else(|| placed.invalid(format!("{name}: не размер ({text})")))
}

fn parse_stream_rate(text: &str) -> Option<u64> {
    let (number, factor) = if let Some(number) = text.strip_suffix(['k', 'K']) {
        (number, 1024u64)
    } else if let Some(number) = text.strip_suffix(['m', 'M']) {
        (number, 1024 * 1024)
    } else if let Some(number) = text.strip_suffix(['g', 'G']) {
        (number, 1024 * 1024 * 1024)
    } else {
        (text, 1)
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u64>().ok()?.checked_mul(factor)
}

fn stream_handshake_timeout(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value.is_zero() {
        return Err(placed.invalid(format!("{name}: время должно быть больше 0")));
    }
    if value > Duration::from_secs(365 * 24 * 3600) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

fn parse_alpn(name: &str, args: &[String], placed: &Placed) -> Result<Vec<Vec<u8>>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен хотя бы один protocol")));
    }
    let mut out = Vec::new();
    for arg in args {
        if arg.is_empty()
            || arg.len() > 255
            || arg
                .bytes()
                .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            return Err(placed.invalid(format!(
                "{name}: protocol должен быть 1..255 байт без управляющих символов"
            )));
        }
        out.push(arg.as_bytes().to_vec());
    }
    Ok(out)
}

fn apply_stream_proxy_tls(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    limits: &mut Limits,
    draft: &mut StreamDraft,
) -> Result<(), ConfigError> {
    let tls = &mut draft.proxy_tls;
    match name {
        "proxy_ssl" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.on = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_certificate" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_certificate_key" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.key = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_crl" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.crl = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_name" => {
            seen_once(&mut tls.seen, name, placed)?;
            let value = one_string(args, placed)?;
            if !crate::tls::valid_client_name(&value) {
                return Err(placed.invalid(
                    "proxy_ssl_name: только литеральное DNS-имя или IP без порта, схемы, пути и $",
                ));
            }
            tls.name = Some(value);
        }
        "proxy_ssl_protocols" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.protocols = Some(parse_proxy_protocols(args, placed)?);
        }
        "proxy_ssl_server_name" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.server_name = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_session_reuse" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.session_reuse = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_trusted_certificate" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.trusted_ca = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_verify" => {
            seen_once(&mut tls.seen, name, placed)?;
            let value = on_off(args, placed, name)?;
            tls.verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "proxy_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "proxy_ssl_ciphers" => {
            seen_once(&mut tls.seen, name, placed)?;
            let policy = parse_tls12_ciphers("proxy_ssl_ciphers", args, placed)?;
            for skipped in &policy.skipped_dhe {
                limits.warnings.insert(format!(
                    "proxy_ssl_ciphers: {skipped} не поддерживается (DHE отсутствует в ring) и пропущен"
                ));
            }
            tls.ciphers = Some(policy);
        }
        "proxy_ssl_alpn" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.alpn = Some(parse_alpn(name, args, placed)?);
        }
        "proxy_ssl_verify_depth"
        | "proxy_ssl_password_file"
        | "proxy_ssl_conf_command"
        | "proxy_ssl_certificate_cache"
        | "proxy_ssl_key_log" => {
            return Err(placed.invalid(format!("{name} не поддерживается")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

fn set_once<T>(
    slot: &mut Option<T>,
    here: &mut bool,
    value: T,
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    if *here {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    *here = true;
    *slot = Some(value);
    Ok(())
}

fn apply_stream_geoip(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    catalog: &mut StreamVarsCatalog,
) -> Result<(), ConfigError> {
    match name {
        "geoip_country" => {
            let src = mmdb_path(base, args, placed, name, catalog.geoip.country_installed())?;
            catalog.geoip.install_country(&src.path).map_err(|_| {
                ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
            })?;
        }
        "geoip_city" => {
            let src = mmdb_path(base, args, placed, name, catalog.geoip.city_installed())?;
            catalog.geoip.install_city(&src.path).map_err(|_| {
                ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
            })?;
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

fn stream_setting(name: &str) -> bool {
    matches!(
        name,
        "ssl_preread"
            | "proxy_connect_timeout"
            | "proxy_timeout"
            | "proxy_protocol_timeout"
            | "proxy_next_upstream"
            | "ssl_handshake_timeout"
            | "ssl_alpn"
            | "proxy_bind"
            | "proxy_socket_keepalive"
            | "proxy_upload_rate"
            | "proxy_download_rate"
            | "proxy_half_close"
            | "proxy_requests"
            | "proxy_responses"
    ) || is_ssl_directive(name)
        || stream_proxy_tls_directive(name)
}

fn stream_access(name: &str) -> bool {
    matches!(name, "allow" | "deny" | "limit_conn" | "set_real_ip_from")
}

fn unready_stmt(stmt: &Stmt) -> Option<ConfigError> {
    let name = match stmt {
        Stmt::Dir { name, .. } | Stmt::Block { name, .. } => name.as_str(),
    };
    if stream_unready(name) {
        Some(place_of(stmt).invalid(format!("{name}: ещё не принимается")))
    } else {
        None
    }
}

fn parse_stream(body: &[Stmt], base: &Path, limits: &mut Limits) -> Result<Runtime, ConfigError> {
    let mut draft = fresh_stream();
    let mut zones = Zones::default();
    let mut upstreams = BTreeMap::new();
    let mut upstream_zones = Vec::new();
    // Как и в HTTP: имена всех map/geo/split_clients/set известны заранее
    // (ленивое вычисление допускает ссылки на объявления ниже), а владение
    // именем проверяется при разборе каждого объявления.
    let mut known = HashSet::new();
    collect_var_names(body, &mut known);
    let mut owners: HashMap<String, &'static str> = HashMap::new();
    let mut catalog = StreamVarsCatalog::default();
    // `log_format` в nginx имеет контекст только stream (не server) и живёт
    // в собственном пространстве имён: HTTP-форматы (включая встроенный
    // combined) stream не видит и наоборот. Как и в HTTP-разборе проекта,
    // форматы собираются заранее, чтобы `access_log` мог ссылаться на
    // объявленный ниже формат.
    let mut formats: HashMap<String, Arc<LogFormat>> = HashMap::new();
    for stmt in body {
        if let Stmt::Dir { name, args, .. } = stmt {
            if name == "log_format" {
                let placed = place_of(stmt);
                let format = parse_log_format(args, &placed, &known, true)?;
                if formats.contains_key(&format.name) {
                    return Err(placed.invalid(format!("log_format {} повторяется", format.name)));
                }
                formats.insert(format.name.clone(), format);
            }
        }
    }
    for stmt in body {
        let placed = place_of(stmt);
        if let Some(err) = unready_stmt(stmt) {
            return Err(err);
        }
        match stmt {
            Stmt::Dir { name, .. } if name == "log_format" => {}
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_stream_access_log(args, &placed, &mut draft, limits, &formats, &known)?;
            }
            Stmt::Dir { name, args, .. } if name == "limit_conn_zone" => {
                // В stream переменных-http нет: ключ проверяется только по
                // встроенным переменным адреса.
                let (key, zone, size) = conn_zone(args, &placed, &HashSet::new())?;
                if zones.conn(&zone).is_some() {
                    return Err(placed.invalid(format!("zone {zone} повторяется")));
                }
                zones.insert_conn(zone, key, size);
            }
            Stmt::Dir { name, args, .. } if name == "geoip_country" || name == "geoip_city" => {
                apply_stream_geoip(name, args, &placed, base, &mut catalog)?;
            }
            Stmt::Dir { name, args, .. } if stream_setting(name) => {
                apply_stream(name, args, &placed, base, limits, &mut draft, &known)?;
            }
            Stmt::Dir { name, args, .. } if stream_access(name) => {
                // В stream доступны только allow/deny/limit_conn/...;
                // auth_request_set здесь не бывает и known/owners не нужны.
                apply_access(
                    name,
                    args,
                    &placed,
                    base,
                    &mut draft.access,
                    &HashSet::new(),
                    &mut HashMap::new(),
                )?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "upstream" => {
                let (group_name, group, zone) =
                    parse_upstream(args, body, &placed, None, Duration::from_secs(30), false)?;
                if upstreams.insert(group_name.clone(), group).is_some() {
                    return Err(placed.invalid(format!("upstream {group_name} повторяется")));
                }
                if let Some(zone) = zone {
                    upstream_zones.push(zone);
                }
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "map" => {
                let map = parse_map(args, body, &placed, &known, VarScope::Stream)?;
                if vars::is_stream_builtin(&map.dest) {
                    return Err(placed.invalid(format!(
                        "map: встроенная переменная {} повторяется",
                        map.dest
                    )));
                }
                claim_var(&mut owners, &map.dest, "map", &placed)?;
                catalog.maps.push(map);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "geo" => {
                let geo = parse_geo(args, body, &placed, &known, VarScope::Stream)?;
                if vars::is_stream_builtin(&geo.dest) {
                    return Err(placed.invalid(format!(
                        "geo: встроенная переменная {} повторяется",
                        geo.dest
                    )));
                }
                claim_var(&mut owners, &geo.dest, "geo", &placed)?;
                catalog.geos.push(geo);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "split_clients" => {
                let split = parse_split(args, body, &placed, &known, VarScope::Stream)?;
                if vars::is_stream_builtin(&split.dest) {
                    return Err(placed.invalid(format!(
                        "split_clients: встроенная переменная {} повторяется",
                        split.dest
                    )));
                }
                claim_var(&mut owners, &split.dest, "split", &placed)?;
                catalog.splits.push(split);
            }
            Stmt::Block { name, .. } if name == "server" => {}
            other => return Err(reject(other)),
        }
    }
    finish_upstream_zones(&upstream_zones)?;
    let catalog = Arc::new(catalog);
    let mut specs = Vec::new();
    let mut tls_drafts: Vec<Vec<StreamTlsServer>> = Vec::new();
    for stmt in body {
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "server" {
                let placed = place_of(stmt);
                if !args.is_empty() {
                    return Err(placed.invalid("у server нет аргументов"));
                }
                let built = parse_stream_server(
                    body,
                    &draft,
                    &zones,
                    &upstreams,
                    base,
                    limits,
                    &placed,
                    &known,
                    &mut owners,
                    &catalog,
                    &formats,
                )?;
                push_stream_server(&mut specs, &mut tls_drafts, built, &placed)?;
            }
        }
    }
    if specs.is_empty() {
        return Err(ConfigError::Invalid("нет listen".into()));
    }
    finish_stream_specs(&mut specs);
    build_stream_tls(&mut specs, &tls_drafts, limits)?;
    Ok(Runtime { specs })
}

#[allow(clippy::too_many_arguments)]
fn parse_stream_server(
    body: &[Stmt],
    parent: &StreamDraft,
    zones: &Zones,
    upstreams: &BTreeMap<String, Arc<Group>>,
    base: &Path,
    limits: &mut Limits,
    server_at: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
    catalog: &Arc<StreamVarsCatalog>,
    formats: &HashMap<String, Arc<LogFormat>>,
) -> Result<StreamBuilt, ConfigError> {
    let mut draft = child_stream(parent);
    let mut listens = Vec::new();
    let mut names = Vec::new();
    let mut pass = None;
    let mut proxy_host: Option<String> = None;
    let mut reply: Option<crate::stream::ReturnText> = None;
    let mut sets: Vec<StreamSet> = Vec::new();
    for stmt in body {
        let placed = place_of(stmt);
        if let Some(err) = unready_stmt(stmt) {
            return Err(err);
        }
        match stmt {
            Stmt::Dir { name, args, .. } if name == "listen" => {
                listens.push(parse_stream_listen(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                names.extend(server_names(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "proxy_pass" => {
                if pass.is_some() {
                    return Err(placed.invalid("proxy_pass повторяется"));
                }
                let (value, host) = parse_stream_pass(args, &placed, upstreams, known)?;
                pass = Some(value);
                proxy_host = Some(host);
            }
            Stmt::Dir { name, args, .. } if name == "return" => {
                if reply.is_some() {
                    return Err(placed.invalid("return повторяется"));
                }
                let [value] = args.as_slice() else {
                    return Err(placed.invalid("return: нужен один аргумент"));
                };
                let text = vars::parse_stream_template(value, false, known)
                    .map_err(|err| placed.invalid(format!("return: {err}")))?;
                reply = Some(crate::stream::ReturnText::from_template(text));
            }
            Stmt::Dir { name, args, .. } if name == "set" => {
                sets.push(parse_stream_set(args, &placed, known, owners)?);
            }
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_stream_access_log(args, &placed, &mut draft, limits, formats, known)?;
            }
            Stmt::Dir { name, args, .. } if stream_setting(name) || stream_unready(name) => {
                apply_stream(name, args, &placed, base, limits, &mut draft, known)?;
                if is_ssl_directive(name) || name == "ssl_alpn" || name == "ssl_handshake_timeout" {
                    draft.ssl_explicit = true;
                }
            }
            Stmt::Dir { name, args, .. } if stream_access(name) => {
                apply_access(
                    name,
                    args,
                    &placed,
                    base,
                    &mut draft.access,
                    &HashSet::new(),
                    &mut HashMap::new(),
                )?;
            }
            other => return Err(reject(other)),
        }
    }
    if listens.is_empty() {
        return Err(server_at.invalid("нет listen"));
    }
    let (pass, reply) = match (pass, reply) {
        (Some(_), Some(_)) => {
            return Err(server_at.invalid("return и proxy_pass несовместимы"));
        }
        (None, None) => return Err(server_at.invalid("нет proxy_pass или return")),
        (Some(pass), None) => (Some(pass), None),
        (None, Some(reply)) => (None, Some(reply)),
    };
    draft.ssl = draft.ssl.over(&parent.ssl);
    let has_ssl = listens.iter().any(|listen| listen.ssl);
    check_stream_ssl(&draft.ssl, has_ssl, draft.ssl_explicit, server_at)?;
    if draft.proxy_tls.certificate.is_some() != draft.proxy_tls.key.is_some() {
        return Err(server_at
            .invalid("proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе"));
    }
    let proxy_tls = match (&pass, draft.proxy_tls.on.unwrap_or(false)) {
        (None, _) | (_, false) => None,
        (Some(Pass::Unix(_)), true) => {
            return Err(server_at.invalid("proxy_ssl не поддерживается с proxy_pass unix:"));
        }
        (Some(_), true) => {
            let tls = &draft.proxy_tls;
            let name = tls
                .name
                .clone()
                .unwrap_or_else(|| proxy_host.clone().unwrap_or_default());
            let (tls12, tls13) = tls.protocols.unwrap_or((true, true));
            let profile = crate::tls::build_client_profile(crate::tls::ClientTlsRequest {
                name,
                server_name: tls.server_name.unwrap_or(false),
                verify: tls.verify.unwrap_or(true),
                trusted: tls.trusted_ca.clone(),
                tls12,
                tls13,
                client_cert: tls.certificate.clone(),
                client_key: tls.key.clone(),
                session_reuse: tls.session_reuse.unwrap_or(true),
                ciphers: tls.ciphers.clone(),
                crl: tls.crl.clone(),
                http2: false,
                // В stream без явного `proxy_ssl_alpn` ALPN не предлагается
                // (в отличие от HTTP-прокси, где default — http/1.1).
                alpn: Some(tls.alpn.clone().unwrap_or_default()),
                owner: crate::tls::TlsClientOwner::Stream,
            })
            .map_err(|message| server_at.invalid(message))?;
            Some(Arc::new(profile))
        }
    };
    let virt = Virt {
        names,
        preread: draft.preread.unwrap_or(false),
        pass,
        reply,
        connect_timeout: draft.connect.unwrap_or_else(|| Duration::from_secs(60)),
        session_timeout: draft.session.unwrap_or_else(|| Duration::from_secs(600)),
        protocol_timeout: draft.protocol.unwrap_or_else(|| Duration::from_secs(30)),
        next_upstream: draft.next.unwrap_or(true),
        bind: draft.bind.clone().flatten(),
        bind_transparent: draft.bind.as_ref().and_then(|item| item.as_ref()).is_some()
            && draft.bind_transparent,
        socket_keepalive: draft.socket_keepalive.unwrap_or(false),
        upload_rate: draft.upload_rate.unwrap_or(0),
        download_rate: draft.download_rate.unwrap_or(0),
        half_close: draft.half_close.unwrap_or(false),
        proxy_requests: draft.proxy_requests.unwrap_or(0),
        proxy_responses: draft.proxy_responses,
        access: stream_gate(&draft.access, zones, server_at)?,
        proxy_tls,
        handshake_timeout: draft
            .handshake_timeout
            .unwrap_or_else(|| Duration::from_secs(60)),
        sets,
        var_catalog: Arc::clone(catalog),
        access_logs: draft.access_logs.clone().unwrap_or_default(),
    };
    Ok(StreamBuilt {
        listens,
        virt,
        ssl: draft.ssl,
        alpn: draft.alpn,
    })
}

fn check_stream_ssl(
    ssl: &SslDraft,
    has_ssl: bool,
    explicit: bool,
    server_at: &Placed,
) -> Result<(), ConfigError> {
    if !has_ssl {
        if explicit {
            return Err(server_at.invalid("ssl-директива без listen ssl"));
        }
        return Ok(());
    }
    if ssl.certificate.is_none() || ssl.key.is_none() {
        return Err(server_at.invalid("ssl: нужны ssl_certificate и ssl_certificate_key"));
    }
    validate_ssl_policy(ssl).map_err(|err| server_at.invalid(err.to_string()))?;
    Ok(())
}

fn parse_stream_listen(args: &[String], placed: &Placed) -> Result<StreamListen, ConfigError> {
    let Some(spec) = args.first() else {
        return Err(placed.invalid("listen без адреса"));
    };
    let mut udp = false;
    let mut proxy_protocol = false;
    let mut default_server = false;
    let mut ssl = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "udp" => udp = true,
            "proxy_protocol" => proxy_protocol = true,
            "default_server" => default_server = true,
            "ssl" => ssl = true,
            other => return Err(placed.invalid(format!("listen: параметр {other} не принимается"))),
        }
    }
    if udp && proxy_protocol {
        return Err(placed.invalid("proxy_protocol: ещё не принимается"));
    }
    if udp && ssl {
        return Err(placed.invalid("listen: ssl несовместим с udp"));
    }
    if ssl && proxy_protocol {
        return Err(placed.invalid("listen: ssl несовместим с proxy_protocol"));
    }
    let bind = if let Some(path) = spec.strip_prefix("unix:") {
        if udp {
            return Err(placed.invalid("listen: параметр udp не принимается"));
        }
        if ssl {
            return Err(placed.invalid("listen: ssl поддерживается только для TCP"));
        }
        BindAddr::Unix(stream_unix_path(path, placed)?)
    } else {
        BindAddr::Inet {
            addr: parse_socket(spec).map_err(|err| placed.wrap(err))?,
            udp,
        }
    };
    Ok(StreamListen {
        bind,
        proxy_protocol,
        default_server,
        ssl,
    })
}

fn parse_stream_pass(
    args: &[String],
    placed: &Placed,
    upstreams: &BTreeMap<String, Arc<Group>>,
    known: &HashSet<String>,
) -> Result<(Pass, String), ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        let template = vars::parse_stream_template(&raw, false, known)
            .map_err(|err| placed.invalid(format!("proxy_pass: {err}")))?;
        // Имя для TLS-профиля у динамического адреса на этапе конфигурации
        // неизвестно: без явного proxy_ssl_name он не строится.
        return Ok((Pass::Dynamic(template), String::new()));
    }
    if let Some(path) = raw.strip_prefix("unix:") {
        return Ok((Pass::Unix(stream_unix_path(path, placed)?), String::new()));
    }
    if let Some(addr) = stream_socket(&raw) {
        // nginx `$proxy_host` для литерального адреса — его хост, а не
        // выбранный SocketAddr (важно для IPv6 и `localhost`).
        let host = if raw.parse::<SocketAddr>().is_ok() {
            addr.ip().to_string()
        } else {
            "localhost".to_string()
        };
        return Ok((Pass::Direct(addr), host));
    }
    if upstream_name(&raw) {
        let group = upstreams
            .get(&raw)
            .cloned()
            .ok_or_else(|| placed.invalid(format!("нет upstream {raw}")))?;
        return Ok((Pass::Group(group), raw));
    }
    Err(placed.invalid("proxy_pass: адрес или upstream"))
}

fn parse_stream_set(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<StreamSet, ConfigError> {
    let [raw_name, value] = args else {
        return Err(placed.invalid("set: имя и значение"));
    };
    let Some(name) = vars::def_name(raw_name) else {
        return Err(placed.invalid("set: имя"));
    };
    if vars::is_stream_builtin(&name) {
        return Err(placed.invalid(format!("set: встроенная переменная {name} повторяется")));
    }
    claim_var(owners, &name, "set", placed)?;
    let value = vars::parse_stream_template(value, false, known)
        .map_err(|err| placed.invalid(format!("set: {err}")))?;
    Ok(StreamSet { name, value })
}

fn stream_unix_path(path: &str, placed: &Placed) -> Result<PathBuf, ConfigError> {
    if path.is_empty() || path.bytes().any(|byte| byte == 0) {
        return Err(placed.invalid("unix: путь"));
    }
    Ok(PathBuf::from(path))
}

fn stream_socket(text: &str) -> Option<SocketAddr> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr);
    }
    let (host, port) = text.rsplit_once(':')?;
    if !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let port = port.parse().ok()?;
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

fn stream_gate(draft: &AccessDraft, zones: &Zones, placed: &Placed) -> Result<Access, ConfigError> {
    let mut conn = Vec::new();
    for item in &draft.conn {
        let zone = zones
            .conn(&item.name)
            .ok_or_else(|| placed.invalid(format!("нет zone {}", item.name)))?;
        conn.push(ConnLimit {
            zone,
            limit: item.limit,
        });
    }
    Ok(Access {
        rules: draft.rules.clone(),
        real_ip: RealIp {
            from: draft.trusted.clone(),
            header: RealHeader::XRealIp,
            recursive: false,
        },
        conn,
        ..Access::default()
    })
}

fn push_stream_server(
    specs: &mut Vec<Spec>,
    tls_drafts: &mut Vec<Vec<StreamTlsServer>>,
    built: StreamBuilt,
    placed: &Placed,
) -> Result<(), ConfigError> {
    let StreamBuilt {
        listens,
        virt,
        ssl,
        alpn,
    } = built;
    let mut seen = Vec::new();
    for listen in listens {
        let StreamListen {
            bind,
            proxy_protocol,
            default_server,
            ssl: listen_ssl,
        } = listen;
        if seen.iter().any(|item| item == &bind) {
            return Err(placed.invalid("listen повторяется"));
        }
        seen.push(bind.clone());
        if listen_ssl && virt.preread {
            return Err(placed.invalid("listen ssl несовместим с ssl_preread"));
        }
        if matches!(bind, BindAddr::Inet { udp: true, .. }) && virt.proxy_tls.is_some() {
            return Err(placed.invalid("proxy_ssl несовместим с listen udp"));
        }
        if let Some(index) = specs.iter().position(|spec| spec.bind == bind) {
            let existing_ssl = !tls_drafts[index].is_empty();
            if existing_ssl != listen_ssl {
                return Err(placed.invalid("listen ssl различается на одном адресе"));
            }
            let spec = &mut specs[index];
            if spec.proxy_protocol != proxy_protocol {
                return Err(placed.invalid("listen proxy_protocol не совпадает"));
            }
            if listen_ssl && spec.handshake_timeout != virt.handshake_timeout {
                return Err(placed.invalid("ssl_handshake_timeout различается на одном адресе"));
            }
            if default_server && spec.seats.iter().any(|seat| seat.default) {
                return Err(placed.invalid("default_server повторяется"));
            }
            spec.seats.push(Seat {
                virt: virt.clone(),
                default: default_server,
            });
            if listen_ssl {
                tls_drafts[index].push(StreamTlsServer {
                    names: virt.names.clone(),
                    ssl: ssl.clone(),
                    alpn: alpn.clone(),
                });
            }
        } else {
            specs.push(Spec {
                bind,
                proxy_protocol,
                preread: false,
                seats: vec![Seat {
                    virt: virt.clone(),
                    default: default_server,
                }],
                tls: None,
                handshake_timeout: virt.handshake_timeout,
            });
            tls_drafts.push(if listen_ssl {
                vec![StreamTlsServer {
                    names: virt.names.clone(),
                    ssl: ssl.clone(),
                    alpn: alpn.clone(),
                }]
            } else {
                Vec::new()
            });
        }
    }
    Ok(())
}

fn finish_stream_specs(specs: &mut [Spec]) {
    for spec in specs {
        if !spec.seats.iter().any(|seat| seat.default) {
            if let Some(seat) = spec.seats.first_mut() {
                seat.default = true;
            }
        }
        spec.preread = spec.seats.iter().any(|seat| seat.virt.preread);
    }
}

/// Собрать один `TlsSetup` на адрес `listen ... ssl`: SNI-resolver получает
/// сертификаты всех server'ов этого адреса, а общая TLS-политика должна
/// совпадать (как в HTTP). Fallback-сертификат — у `default_server`.
fn build_stream_tls(
    specs: &mut [Spec],
    drafts: &[Vec<StreamTlsServer>],
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    check_ocsp_cache_zone_sizes(drafts.iter().flatten().map(|server| &server.ssl.ocsp_cache))?;
    for (index, spec) in specs.iter_mut().enumerate() {
        let servers = &drafts[index];
        if servers.is_empty() {
            continue;
        }
        let protocols = same_value(
            servers.iter().map(|server| server.ssl.protocols),
            "ssl_protocols различается на одном адресе",
        )?;
        let verify_client = same_value(
            servers.iter().map(|server| server.ssl.verify_client),
            "ssl_verify_client различается на одном адресе",
        )?;
        let client_ca = same_value(
            servers.iter().map(|server| server.ssl.client_ca.clone()),
            "ssl_client_certificate различается на одном адресе",
        )?;
        let trusted_ca = same_value(
            servers.iter().map(|server| server.ssl.trusted_ca.clone()),
            "ssl_trusted_certificate различается на одном адресе",
        )?;
        let crl = same_value(
            servers.iter().map(|server| server.ssl.crl.clone()),
            "ssl_crl различается на одном адресе",
        )?;
        let ocsp = same_value(
            servers.iter().map(|server| server.ssl.ocsp),
            "ssl_ocsp различается на одном адресе",
        )?;
        let ocsp_responder = same_value(
            servers
                .iter()
                .map(|server| server.ssl.ocsp_responder.clone()),
            "ssl_ocsp_responder различается на одном адресе",
        )?;
        let ocsp_cache = same_value(
            servers.iter().map(|server| server.ssl.ocsp_cache.clone()),
            "ssl_ocsp_cache различается на одном адресе",
        )?;
        let ciphers = same_value(
            servers.iter().map(|server| server.ssl.ciphers.clone()),
            "ssl_ciphers различается на одном адресе",
        )?;
        let prefer_server_ciphers = same_value(
            servers
                .iter()
                .map(|server| server.ssl.prefer_server_ciphers),
            "ssl_prefer_server_ciphers различается на одном адресе",
        )?;
        let curves = same_value(
            servers.iter().map(|server| server.ssl.curves.clone()),
            "ssl_ecdh_curve различается на одном адресе",
        )?;
        let session_cache = same_value(
            servers
                .iter()
                .map(|server| server.ssl.sessions.cache.clone()),
            "ssl_session_cache различается на одном адресе",
        )?;
        let session_timeout = same_value(
            servers.iter().map(|server| server.ssl.sessions.timeout),
            "ssl_session_timeout различается на одном адресе",
        )?;
        let session_tickets = same_value(
            servers.iter().map(|server| server.ssl.sessions.tickets),
            "ssl_session_tickets различается на одном адресе",
        )?;
        let alpn = same_value(
            servers.iter().map(|server| server.alpn.clone()),
            "ssl_alpn различается на одном адресе",
        )?;
        let mut identities = Vec::with_capacity(servers.len());
        let mut staple_refresh = Vec::new();
        for (seat_index, server) in servers.iter().enumerate() {
            let cert = server
                .ssl
                .certificate
                .clone()
                .ok_or_else(|| ConfigError::Invalid("ssl: нет ssl_certificate".into()))?;
            let key = server
                .ssl
                .key
                .clone()
                .ok_or_else(|| ConfigError::Invalid("ssl: нет ssl_certificate_key".into()))?;
            let default = spec.seats.get(seat_index).is_some_and(|seat| seat.default);
            identities.push(crate::tls::Identity {
                names: server.names.clone(),
                default,
                cert: cert.clone(),
                key,
                stapling: http_stapling(&server.ssl, &cert),
            });
            if let Some(target) = network_staple_refresh(&server.ssl, &cert, &server.names, default)
            {
                staple_refresh.push(target);
            }
        }
        let (tls12, tls13) = protocols.unwrap_or((true, true));
        let setup = crate::tls::build(crate::tls::TlsRequest {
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
            http2: false,
            alpn: Some(alpn.unwrap_or_default()),
            acme_tls_alpn: false,
            staple_refresh,
            ciphers,
            prefer_server_ciphers: prefer_server_ciphers.unwrap_or(false),
            curves: curves.unwrap_or_default(),
            sessions: crate::tls::SessionSettings {
                cache: session_cache,
                timeout: session_timeout,
                tickets: session_tickets,
            },
        })
        .map_err(ConfigError::Invalid)?;
        for warning in &setup.warnings {
            limits.warnings.insert(warning.clone());
        }
        spec.tls = Some(setup);
    }
    Ok(())
}

#[derive(Clone)]
struct MailAuth {
    /// Authority for the `Host:` header, exactly as written in the URL.
    host: String,
    port: u16,
    /// Hostname when the authority is not an IP literal (or `localhost`).
    name: Option<String>,
    /// Numeric target, or the legacy loopback alias `localhost`.
    ip: Option<IpAddr>,
    path: String,
}

#[derive(Clone)]
struct MailDraft {
    auth: Option<MailAuth>,
    auth_here: bool,
    auth_headers: Vec<AuthHttpHeader>,
    auth_headers_here: bool,
    auth_pass_client_cert: Option<bool>,
    auth_pass_client_cert_here: bool,
    auth_timeout: Option<Duration>,
    auth_timeout_here: bool,
    command_timeout: Option<Duration>,
    command_timeout_here: bool,
    proxy_timeout: Option<Duration>,
    proxy_timeout_here: bool,
    smtp_greeting_delay: Option<Duration>,
    smtp_greeting_delay_here: bool,
    proxy_protocol: Option<bool>,
    proxy_protocol_here: bool,
    /// `xclient on|off` (mail proxy, SMTP): default on.
    xclient: Option<bool>,
    xclient_here: bool,
    /// `proxy_smtp_auth on|off` (mail proxy, SMTP): default off.
    proxy_smtp_auth: Option<bool>,
    proxy_smtp_auth_here: bool,
    /// `proxy_pass_error_message on|off` (mail proxy): передавать клиенту
    /// ответ backend, не совпавший с ожидаемым. Default off.
    proxy_pass_error_message: Option<bool>,
    proxy_pass_error_message_here: bool,
    max_errors: Option<u32>,
    max_errors_here: bool,
    starttls: Option<StartTls>,
    starttls_here: bool,
    ssl: SslDraft,
    /// Клиентский TLS к почтовому backend (`proxy_ssl on`).
    proxy_tls: MailClientTlsDraft,
    server_name: Option<String>,
    server_name_here: bool,
    smtp_capabilities: Option<Vec<String>>,
    smtp_capabilities_here: bool,
    smtp_auth: Option<u8>,
    smtp_auth_here: bool,
    pop3_auth: Option<u8>,
    pop3_auth_here: bool,
    imap_auth: Option<u8>,
    imap_auth_here: bool,
    pop3_capabilities: Option<Vec<String>>,
    pop3_capabilities_here: bool,
    imap_capabilities: Option<Vec<String>>,
    imap_capabilities_here: bool,
    /// Effective mail/server `resolver` settings and the committed async
    /// resolver instance. As in the http contexts, a local `resolver` or
    /// `resolver_timeout` rebuilds the instance; otherwise the parent's
    /// instance (and its cache) is inherited.
    resolver_spec: Option<ResolverSpec>,
    resolver_timeout: Duration,
    resolver_here: bool,
    resolver_timeout_here: bool,
    resolver: Option<Arc<crate::dns::Resolver>>,
    /// `set_real_ip_from` в mail/server: сети доверенных socket peer'ов для
    /// effective адреса из входного PROXY protocol.
    real_ip_from: Vec<crate::access::Net>,
    real_ip_from_here: bool,
}

#[derive(Clone, Debug, Default)]
struct MailClientTlsDraft {
    on: Option<bool>,
    certificate: Option<PathBuf>,
    key: Option<PathBuf>,
    crl: Option<PathBuf>,
    name: Option<String>,
    protocols: Option<(bool, bool)>,
    server_name: Option<bool>,
    session_reuse: Option<bool>,
    trusted_ca: Option<PathBuf>,
    verify: Option<bool>,
    ciphers: Option<crate::tls::CipherPolicy>,
    /// `proxy_ssl_*`, уже заданные на этом уровне (duplicate error).
    seen: Vec<String>,
}

struct MailBuilt {
    /// `listen` адрес, неявный TLS и обязательный входной PROXY protocol.
    listens: Vec<(SocketAddr, bool, bool)>,
    session: Arc<Session>,
}

fn fresh_mail() -> MailDraft {
    MailDraft {
        auth: None,
        auth_here: false,
        auth_headers: Vec::new(),
        auth_headers_here: false,
        auth_pass_client_cert: None,
        auth_pass_client_cert_here: false,
        auth_timeout: None,
        auth_timeout_here: false,
        command_timeout: None,
        command_timeout_here: false,
        proxy_timeout: None,
        proxy_timeout_here: false,
        smtp_greeting_delay: None,
        smtp_greeting_delay_here: false,
        proxy_protocol: None,
        proxy_protocol_here: false,
        xclient: None,
        xclient_here: false,
        proxy_smtp_auth: None,
        proxy_smtp_auth_here: false,
        proxy_pass_error_message: None,
        proxy_pass_error_message_here: false,
        max_errors: None,
        max_errors_here: false,
        starttls: None,
        starttls_here: false,
        ssl: SslDraft::default(),
        proxy_tls: MailClientTlsDraft::default(),
        server_name: None,
        server_name_here: false,
        smtp_capabilities: None,
        smtp_capabilities_here: false,
        smtp_auth: None,
        smtp_auth_here: false,
        pop3_auth: None,
        pop3_auth_here: false,
        imap_auth: None,
        imap_auth_here: false,
        pop3_capabilities: None,
        pop3_capabilities_here: false,
        imap_capabilities: None,
        imap_capabilities_here: false,
        resolver_spec: None,
        resolver_timeout: Duration::from_secs(30),
        resolver_here: false,
        resolver_timeout_here: false,
        resolver: None,
        real_ip_from: Vec::new(),
        real_ip_from_here: false,
    }
}

fn child_mail(parent: &MailDraft) -> MailDraft {
    let mut child = parent.clone();
    child.auth_here = false;
    child.auth_headers_here = false;
    child.auth_pass_client_cert_here = false;
    child.auth_timeout_here = false;
    child.command_timeout_here = false;
    child.proxy_timeout_here = false;
    child.smtp_greeting_delay_here = false;
    child.proxy_protocol_here = false;
    child.xclient_here = false;
    child.proxy_smtp_auth_here = false;
    child.proxy_pass_error_message_here = false;
    child.max_errors_here = false;
    child.starttls_here = false;
    child.server_name_here = false;
    child.smtp_capabilities_here = false;
    child.smtp_auth_here = false;
    child.pop3_auth_here = false;
    child.imap_auth_here = false;
    child.pop3_capabilities_here = false;
    child.imap_capabilities_here = false;
    child.resolver_here = false;
    child.resolver_timeout_here = false;
    child.real_ip_from_here = false;
    child.proxy_tls.seen.clear();
    child
}

impl MailDraft {
    /// Build the async resolver for this context when `resolver` or
    /// `resolver_timeout` was set here. Without a local override the inherited
    /// instance (and its shared cache) is kept.
    fn commit_resolver(&mut self) {
        if !(self.resolver_here || self.resolver_timeout_here) {
            return;
        }
        self.resolver = self.resolver_spec.as_ref().map(|spec| {
            Arc::new(crate::dns::Resolver::new(crate::dns::ResolverConfig {
                nameservers: spec.nameservers.clone(),
                timeout: self.resolver_timeout,
                ipv6: spec.ipv6,
                ipv4: spec.ipv4,
                valid: spec.valid,
                cache_capacity: crate::dns::ResolverConfig::DEFAULT_CACHE_CAPACITY,
            }))
        });
    }
}

fn is_mail_directive(name: &str) -> bool {
    matches!(
        name,
        "mail"
            | "protocol"
            | "server_name"
            | "auth_http"
            | "auth_http_timeout"
            | "timeout"
            | "max_errors"
            | "starttls"
    ) || is_mail_ssl_directive(name)
        || mail_proxy_tls_directive(name)
}

/// Клиентские TLS-директивы mail-прокси (`mail`, `server`). Неподдерживаемые
/// по смыслу директивы из этого списка отвергаются явно в
/// `apply_mail_proxy_tls`, а не считаются неизвестными.
fn mail_proxy_tls_directive(name: &str) -> bool {
    matches!(
        name,
        "proxy_ssl"
            | "proxy_ssl_certificate"
            | "proxy_ssl_certificate_key"
            | "proxy_ssl_crl"
            | "proxy_ssl_name"
            | "proxy_ssl_protocols"
            | "proxy_ssl_server_name"
            | "proxy_ssl_session_reuse"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify"
            | "proxy_ssl_ciphers"
            | "proxy_ssl_verify_depth"
            | "proxy_ssl_password_file"
            | "proxy_ssl_conf_command"
            | "proxy_ssl_certificate_cache"
            | "proxy_ssl_key_log"
            | "proxy_ssl_alpn"
    )
}

fn is_mail_ssl_directive(name: &str) -> bool {
    matches!(
        name,
        "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols"
            | "ssl_ciphers"
            | "ssl_prefer_server_ciphers"
            | "ssl_ecdh_curve"
            | "ssl_session_cache"
            | "ssl_session_timeout"
            | "ssl_session_tickets"
            | "ssl_session_ticket_key"
            | "ssl_verify_client"
            | "ssl_client_certificate"
            | "ssl_trusted_certificate"
            | "ssl_crl"
            | "ssl_dhparam"
            | "ssl_verify_depth"
            | "ssl_password_file"
            | "ssl_conf_command"
            | "ssl_certificate_compression"
    )
}

fn apply_mail_ssl(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    draft: &mut SslDraft,
) -> Result<(), ConfigError> {
    if name == "ssl_certificate_compression" {
        return Err(placed.invalid("ssl_certificate_compression не поддерживается"));
    }
    apply_ssl(name, args, placed, base, draft)
}

/// Разбор `proxy_ssl_*` в mail/server. Набор и семантика совпадают со
/// stream-версией: verify по умолчанию on (безопасный default nginr), SNI по
/// умолчанию off, resumption по умолчанию on, ciphers — только точный
/// TLS1.2-allowlist. ALPN почтовым протоколам не нужен и не поддерживается.
fn apply_mail_proxy_tls(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    limits: &mut Limits,
    draft: &mut MailDraft,
) -> Result<(), ConfigError> {
    let tls = &mut draft.proxy_tls;
    match name {
        "proxy_ssl" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.on = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_certificate" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_certificate_key" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.key = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_crl" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.crl = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_name" => {
            seen_once(&mut tls.seen, name, placed)?;
            let value = one_string(args, placed)?;
            if !crate::tls::valid_client_name(&value) {
                return Err(placed.invalid(
                    "proxy_ssl_name: только литеральное DNS-имя или IP без порта, схемы, пути и $",
                ));
            }
            tls.name = Some(value);
        }
        "proxy_ssl_protocols" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.protocols = Some(parse_proxy_protocols(args, placed)?);
        }
        "proxy_ssl_server_name" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.server_name = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_session_reuse" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.session_reuse = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_trusted_certificate" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.trusted_ca = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_verify" => {
            seen_once(&mut tls.seen, name, placed)?;
            let value = on_off(args, placed, name)?;
            tls.verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "proxy_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "proxy_ssl_ciphers" => {
            seen_once(&mut tls.seen, name, placed)?;
            let policy = parse_tls12_ciphers("proxy_ssl_ciphers", args, placed)?;
            for skipped in &policy.skipped_dhe {
                limits.warnings.insert(format!(
                    "proxy_ssl_ciphers: {skipped} не поддерживается (DHE отсутствует в ring) и пропущен"
                ));
            }
            tls.ciphers = Some(policy);
        }
        "proxy_ssl_verify_depth"
        | "proxy_ssl_password_file"
        | "proxy_ssl_conf_command"
        | "proxy_ssl_certificate_cache"
        | "proxy_ssl_key_log"
        | "proxy_ssl_alpn" => {
            return Err(placed.invalid(format!("{name} не поддерживается")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

fn mail_setting(name: &str) -> bool {
    matches!(
        name,
        "auth_http"
            | "auth_http_header"
            | "auth_http_pass_client_cert"
            | "auth_http_timeout"
            | "timeout"
            | "proxy_timeout"
            | "smtp_greeting_delay"
            | "proxy_protocol"
            | "xclient"
            | "proxy_smtp_auth"
            | "proxy_pass_error_message"
            | "smtp_auth"
            | "pop3_auth"
            | "imap_auth"
            | "max_errors"
            | "starttls"
            | "smtp_capabilities"
            | "pop3_capabilities"
            | "imap_capabilities"
            | "resolver"
            | "resolver_timeout"
            | "set_real_ip_from"
    )
}

fn apply_mail(
    name: &str,
    args: &[String],
    placed: &Placed,
    _base: &Path,
    draft: &mut MailDraft,
) -> Result<(), ConfigError> {
    match name {
        "auth_http" => set_once(
            &mut draft.auth,
            &mut draft.auth_here,
            parse_auth_http(args, placed)?,
            placed,
            name,
        ),
        "auth_http_header" => apply_mail_auth_header(
            &mut draft.auth_headers,
            &mut draft.auth_headers_here,
            args,
            placed,
        ),
        "auth_http_pass_client_cert" => set_once(
            &mut draft.auth_pass_client_cert,
            &mut draft.auth_pass_client_cert_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "auth_http_timeout" => set_once(
            &mut draft.auth_timeout,
            &mut draft.auth_timeout_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "timeout" => set_once(
            &mut draft.command_timeout,
            &mut draft.command_timeout_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_timeout" => set_once(
            &mut draft.proxy_timeout,
            &mut draft.proxy_timeout_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "smtp_greeting_delay" => set_once(
            &mut draft.smtp_greeting_delay,
            &mut draft.smtp_greeting_delay_here,
            cache_lock_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_protocol" => set_once(
            &mut draft.proxy_protocol,
            &mut draft.proxy_protocol_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "xclient" => set_once(
            &mut draft.xclient,
            &mut draft.xclient_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_smtp_auth" => set_once(
            &mut draft.proxy_smtp_auth,
            &mut draft.proxy_smtp_auth_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_pass_error_message" => set_once(
            &mut draft.proxy_pass_error_message,
            &mut draft.proxy_pass_error_message_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "max_errors" => {
            let value = one_u32(args, placed)?;
            if value == 0 {
                return Err(placed.invalid("max_errors вне диапазона"));
            }
            set_once(
                &mut draft.max_errors,
                &mut draft.max_errors_here,
                value,
                placed,
                name,
            )
        }
        "starttls" => set_once(
            &mut draft.starttls,
            &mut draft.starttls_here,
            parse_starttls(args, placed)?,
            placed,
            name,
        ),
        "smtp_capabilities" => apply_mail_capabilities(
            &mut draft.smtp_capabilities,
            &mut draft.smtp_capabilities_here,
            args,
            placed,
            name,
        ),
        "pop3_capabilities" => apply_mail_capabilities(
            &mut draft.pop3_capabilities,
            &mut draft.pop3_capabilities_here,
            args,
            placed,
            name,
        ),
        "imap_capabilities" => apply_mail_capabilities(
            &mut draft.imap_capabilities,
            &mut draft.imap_capabilities_here,
            args,
            placed,
            name,
        ),
        "smtp_auth" => apply_mail_auth_mask(
            name,
            args,
            &mut draft.smtp_auth,
            &mut draft.smtp_auth_here,
            &[
                ("plain", crate::mail::MAIL_AUTH_PLAIN),
                ("login", crate::mail::MAIL_AUTH_LOGIN),
                ("cram-md5", crate::mail::MAIL_AUTH_CRAM_MD5),
                ("external", crate::mail::MAIL_AUTH_EXTERNAL),
                ("none", crate::mail::MAIL_AUTH_NONE),
            ],
            placed,
        ),
        "pop3_auth" => apply_mail_auth_mask(
            name,
            args,
            &mut draft.pop3_auth,
            &mut draft.pop3_auth_here,
            &[
                ("plain", crate::mail::MAIL_AUTH_PLAIN),
                ("apop", crate::mail::MAIL_AUTH_APOP),
                ("cram-md5", crate::mail::MAIL_AUTH_CRAM_MD5),
                ("external", crate::mail::MAIL_AUTH_EXTERNAL),
            ],
            placed,
        ),
        "imap_auth" => apply_mail_auth_mask(
            name,
            args,
            &mut draft.imap_auth,
            &mut draft.imap_auth_here,
            &[
                ("plain", crate::mail::MAIL_AUTH_PLAIN),
                ("login", crate::mail::MAIL_AUTH_LOGIN),
                ("cram-md5", crate::mail::MAIL_AUTH_CRAM_MD5),
                ("external", crate::mail::MAIL_AUTH_EXTERNAL),
            ],
            placed,
        ),
        "resolver" => {
            if draft.resolver_here {
                return Err(placed.invalid("resolver: директива уже задана на этом уровне"));
            }
            draft.resolver_spec = if resolver_is_off(args) {
                None
            } else {
                Some(parse_resolver(args, placed)?)
            };
            draft.resolver_here = true;
            Ok(())
        }
        "resolver_timeout" => {
            if draft.resolver_timeout_here {
                return Err(placed.invalid("resolver_timeout: директива уже задана на этом уровне"));
            }
            draft.resolver_timeout = parse_resolver_timeout(args, placed)?;
            draft.resolver_timeout_here = true;
            Ok(())
        }
        "set_real_ip_from" => {
            let text = one_string(args, placed)?;
            let net = crate::access::parse_net(&text)
                .map_err(|_| placed.invalid("set_real_ip_from: адрес"))?;
            if !draft.real_ip_from_here {
                draft.real_ip_from.clear();
                draft.real_ip_from_here = true;
            }
            draft.real_ip_from.push(net);
            Ok(())
        }
        _ => Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
}

/// Битовый набор механизмов `smtp_auth`/`pop3_auth`/`imap_auth`: zero args —
/// ошибка, токены case-insensitive, повторы допустимы; первая директива
/// уровня заменяет inherited, последующие на том же уровне дописываются.
fn apply_mail_auth_mask(
    name: &str,
    args: &[String],
    slot: &mut Option<u8>,
    here: &mut bool,
    allowed: &[(&str, u8)],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен хотя бы один механизм")));
    }
    let mut mask = if *here { slot.unwrap_or(0) } else { 0 };
    for token in args {
        let lower = token.to_ascii_lowercase();
        let Some((_, bit)) = allowed.iter().find(|(candidate, _)| *candidate == lower) else {
            return Err(placed.invalid(format!("{name}: неизвестный механизм {token}")));
        };
        mask |= *bit;
    }
    *slot = Some(mask);
    *here = true;
    Ok(())
}

/// `auth_http_header name value` — значение литеральное (nginx не раскрывает
/// в нём переменные). Первая директива на уровне заменяет унаследованный
/// список, последующие дописывают; повторы имён разрешены. Имя — HTTP-token,
/// в значении запрещены управляющие байты (`\r`, `\n`, NUL и остальные
/// C0/DEL), иначе запрос к auth_http можно было бы расщепить.
fn apply_mail_auth_header(
    headers: &mut Vec<AuthHttpHeader>,
    here: &mut bool,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if args.len() != 2 {
        return Err(placed.invalid("auth_http_header: имя и значение"));
    }
    let (name, value) = (&args[0], &args[1]);
    if !header_token(name) {
        return Err(placed.invalid("auth_http_header: имя"));
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(placed.invalid("auth_http_header: управляющий символ в значении"));
    }
    if !*here {
        headers.clear();
        *here = true;
    }
    headers.push(AuthHttpHeader {
        name: name.clone(),
        value: value.clone(),
    });
    Ok(())
}

/// Добавляет capabilities текущего уровня. Первая директива на уровне
/// перекрывает унаследованный список (как пустой массив в nginx до merge),
/// последующие директивы того же уровня дописывают значения.
fn apply_mail_capabilities(
    slot: &mut Option<Vec<String>>,
    here: &mut bool,
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    let values = parse_mail_capabilities(name, args, placed)?;
    if !*here {
        *slot = Some(Vec::new());
        *here = true;
    }
    if let Some(list) = slot.as_mut() {
        list.extend(values);
    }
    Ok(())
}

/// Строка capability не должна ломать формат ответа: перевод строки или
/// нулевой байт дали бы инъекцию собственной строки протокола.
fn parse_mail_capabilities(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен аргумент")));
    }
    let mut values = Vec::with_capacity(args.len());
    for arg in args {
        if arg.trim().is_empty() || arg.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(placed.invalid(format!("{name}: недопустимый аргумент")));
        }
        values.push(arg.clone());
    }
    Ok(values)
}

fn parse_starttls(args: &[String], placed: &Placed) -> Result<StartTls, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "on" => Ok(StartTls::On),
        "off" => Ok(StartTls::Off),
        "only" => Ok(StartTls::Only),
        _ => Err(placed.invalid("starttls: on, off или only")),
    }
}

fn parse_auth_http(args: &[String], placed: &Placed) -> Result<MailAuth, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid("auth_http: ещё не принимается"));
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(placed.invalid("auth_http: http://адрес"));
    };
    if scheme.eq_ignore_ascii_case("https") {
        return Err(placed.invalid("auth_http: ещё не принимается"));
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(placed.invalid("auth_http: http://адрес"));
    }
    let (host_port, path) = rest
        .split_once('/')
        .ok_or_else(|| placed.invalid("auth_http: путь"))?;
    let path = format!("/{path}");
    if path
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0 || byte == b' ')
    {
        return Err(placed.invalid("auth_http: путь"));
    }
    let (ip, name, port, host) = parse_auth_host(host_port, placed)?;
    Ok(MailAuth {
        host,
        port,
        name,
        ip,
        path,
    })
}

/// Split an `auth_http` authority into an optional numeric IP, an optional
/// hostname, the port and the text used for the `Host:` header. A plain
/// `localhost` keeps the project-wide legacy meaning of 127.0.0.1 (no DNS
/// query); every other hostname is resolved later (through the async DNS core
/// when a mail/server `resolver` is configured, otherwise once through the OS
/// at configuration time). IPv6 literals require brackets.
fn parse_auth_host(
    host_port: &str,
    placed: &Placed,
) -> Result<(Option<IpAddr>, Option<String>, u16, String), ConfigError> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ip_text, after)) = rest.split_once(']') else {
            return Err(placed.invalid("auth_http: адрес"));
        };
        let ip: IpAddr = ip_text
            .parse()
            .map_err(|_| placed.invalid("auth_http: адрес"))?;
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(placed.invalid("auth_http: порт"));
        };
        let port = auth_port(port_text, placed)?;
        return Ok((Some(ip), None, port, format!("[{ip}]:{port}")));
    }
    if host_port.matches(':').count() != 1 {
        return Err(placed.invalid("auth_http: адрес"));
    }
    let Some((host_text, port_text)) = host_port.rsplit_once(':') else {
        return Err(placed.invalid("auth_http: порт"));
    };
    let port = auth_port(port_text, placed)?;
    if let Ok(ip) = host_text.parse::<IpAddr>() {
        return Ok((Some(ip), None, port, format!("{ip}:{port}")));
    }
    if host_text.eq_ignore_ascii_case("localhost") {
        return Ok((
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            port,
            format!("{host_text}:{port}"),
        ));
    }
    if !valid_dns_host(host_text) {
        return Err(placed.invalid("auth_http: адрес"));
    }
    Ok((
        None,
        Some(host_text.to_string()),
        port,
        format!("{host_text}:{port}"),
    ))
}

fn auth_port(text: &str, placed: &Placed) -> Result<u16, ConfigError> {
    let port: u16 = text
        .parse()
        .map_err(|_| placed.invalid("auth_http: порт"))?;
    if port == 0 {
        return Err(placed.invalid("auth_http: порт"));
    }
    Ok(port)
}

fn parse_mail(body: &[Stmt], base: &Path, limits: &mut Limits) -> Result<MailRuntime, ConfigError> {
    let mut draft = fresh_mail();
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                let value = parse_mail_server_name(args, &placed)?;
                set_once(
                    &mut draft.server_name,
                    &mut draft.server_name_here,
                    value,
                    &placed,
                    name,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_mail_ssl_directive(name) => {
                apply_mail_ssl(name, args, &placed, base, &mut draft.ssl)?;
            }
            Stmt::Dir { name, args, .. } if mail_proxy_tls_directive(name) => {
                apply_mail_proxy_tls(name, args, &placed, base, limits, &mut draft)?;
            }
            Stmt::Dir { name, args, .. } if mail_setting(name) => {
                apply_mail(name, args, &placed, base, &mut draft)?;
            }
            Stmt::Block { name, .. } if name == "server" => {}
            other => return Err(reject(other)),
        }
    }
    draft.commit_resolver();
    let mut doors = Vec::new();
    for stmt in body {
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "server" {
                let placed = place_of(stmt);
                if !args.is_empty() {
                    return Err(placed.invalid("у server нет аргументов"));
                }
                let built = parse_mail_server(body, &draft, base, &placed, limits)?;
                for (listen, implicit_tls, proxy_protocol) in built.listens {
                    if doors.iter().any(|door: &MailDoor| door.listen == listen) {
                        return Err(placed.invalid("listen повторяется"));
                    }
                    doors.push(MailDoor {
                        listen,
                        session: Arc::clone(&built.session),
                        implicit_tls,
                        proxy_protocol,
                    });
                }
            }
        }
    }
    if doors.is_empty() {
        return Err(ConfigError::Invalid("нет listen".into()));
    }
    Ok(MailRuntime { doors })
}

fn parse_mail_server(
    body: &[Stmt],
    parent: &MailDraft,
    base: &Path,
    server_at: &Placed,
    limits: &mut Limits,
) -> Result<MailBuilt, ConfigError> {
    let mut draft = child_mail(parent);
    let mut local_ssl = SslDraft::default();
    let mut listens = Vec::new();
    let mut protocol = None;
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "listen" => {
                let (addr, implicit_tls, proxy_protocol) = parse_mail_listen(args, &placed)?;
                if listens.iter().any(|(seen, _, _)| *seen == addr) {
                    return Err(placed.invalid("listen повторяется"));
                }
                listens.push((addr, implicit_tls, proxy_protocol));
            }
            Stmt::Dir { name, args, .. } if name == "protocol" => {
                if protocol.is_some() {
                    return Err(placed.invalid("protocol повторяется"));
                }
                protocol = Some(parse_mail_protocol(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                let value = parse_mail_server_name(args, &placed)?;
                set_once(
                    &mut draft.server_name,
                    &mut draft.server_name_here,
                    value,
                    &placed,
                    name,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_mail_ssl_directive(name) => {
                apply_mail_ssl(name, args, &placed, base, &mut local_ssl)?;
            }
            Stmt::Dir { name, args, .. } if mail_proxy_tls_directive(name) => {
                apply_mail_proxy_tls(name, args, &placed, base, limits, &mut draft)?;
            }
            Stmt::Dir { name, args, .. } if mail_setting(name) => {
                apply_mail(name, args, &placed, base, &mut draft)?;
            }
            other => return Err(reject(other)),
        }
    }
    draft.commit_resolver();
    if listens.is_empty() {
        return Err(server_at.invalid("нет listen"));
    }
    let Some(protocol) = protocol else {
        return Err(server_at.invalid("нет protocol"));
    };
    draft.ssl = local_ssl.over(&parent.ssl);
    let implicit_tls = listens.iter().any(|(_, ssl, _)| *ssl);
    let session = finish_mail_session(&draft, protocol, server_at, implicit_tls, limits)?;
    Ok(MailBuilt {
        listens,
        session: Arc::new(session),
    })
}

fn parse_mail_protocol(args: &[String], placed: &Placed) -> Result<MailProtocol, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "imap" => Ok(MailProtocol::Imap),
        "pop3" => Ok(MailProtocol::Pop3),
        "smtp" => Ok(MailProtocol::Smtp),
        other => Err(placed.invalid(format!("protocol: {other}"))),
    }
}

fn parse_mail_listen(
    args: &[String],
    placed: &Placed,
) -> Result<(SocketAddr, bool, bool), ConfigError> {
    let Some(spec) = args.first() else {
        return Err(placed.invalid("listen без адреса"));
    };
    if spec.starts_with("unix:") {
        return Err(placed.invalid("unix: ещё не принимается"));
    }
    let mut ssl = false;
    let mut proxy_protocol = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "ssl" => {
                if ssl {
                    return Err(placed.invalid("listen: параметр ssl повторяется"));
                }
                ssl = true;
            }
            "proxy_protocol" => {
                if proxy_protocol {
                    return Err(placed.invalid("listen: параметр proxy_protocol повторяется"));
                }
                proxy_protocol = true;
            }
            other => {
                return Err(placed.invalid(format!("listen: параметр {other} не принимается")));
            }
        }
    }
    Ok((
        parse_socket(spec).map_err(|err| placed.wrap(err))?,
        ssl,
        proxy_protocol,
    ))
}

fn finish_mail_session(
    draft: &MailDraft,
    protocol: MailProtocol,
    placed: &Placed,
    implicit_tls: bool,
    limits: &mut Limits,
) -> Result<Session, ConfigError> {
    let Some(auth) = &draft.auth else {
        return Err(placed.invalid("нет auth_http"));
    };
    let auth_endpoint = finish_mail_auth(auth, draft.resolver.as_ref(), placed)?;
    let starttls = draft.starttls.unwrap_or(StartTls::Off);
    let configured_capabilities = match protocol {
        MailProtocol::Smtp => draft.smtp_capabilities.clone(),
        MailProtocol::Pop3 => draft.pop3_capabilities.clone(),
        MailProtocol::Imap => draft.imap_capabilities.clone(),
    };
    let capabilities = configured_capabilities.unwrap_or_else(|| {
        protocol
            .default_capabilities()
            .iter()
            .map(|capability| (*capability).to_string())
            .collect()
    });
    let verify_client = draft
        .ssl
        .verify_client
        .unwrap_or(crate::tls::ClientVerify::Off);
    let tls = if implicit_tls || starttls != StartTls::Off {
        let cert = draft
            .ssl
            .certificate
            .as_ref()
            .ok_or_else(|| placed.invalid("нет ssl_certificate"))?;
        let key = draft
            .ssl
            .key
            .as_ref()
            .ok_or_else(|| placed.invalid("нет ssl_certificate_key"))?;
        let (tls12, tls13) = draft.ssl.protocols.unwrap_or((true, true));
        let setup = crate::tls::build(crate::tls::TlsRequest {
            identities: vec![crate::tls::Identity {
                names: draft.server_name.iter().cloned().collect(),
                default: true,
                cert: cert.clone(),
                key: key.clone(),
                stapling: draft.ssl.stapling.clone(),
            }],
            tls12,
            tls13,
            client_ca: draft.ssl.client_ca.clone(),
            trusted_ca: draft.ssl.trusted_ca.clone(),
            verify_client,
            ocsp: crate::tls::ClientOcsp::Off,
            ocsp_responder: None,
            ocsp_cache: crate::tls::OcspCache::Off,
            crl: draft.ssl.crl.clone(),
            http2: false,
            alpn: Some(Vec::new()),
            acme_tls_alpn: false,
            staple_refresh: Vec::new(),
            ciphers: draft.ssl.ciphers.clone(),
            prefer_server_ciphers: draft.ssl.prefer_server_ciphers.unwrap_or(false),
            curves: draft.ssl.curves.clone().unwrap_or_default(),
            sessions: draft.ssl.sessions.clone(),
        })
        .map_err(|message| placed.invalid(message))?;
        for warning in &setup.warnings {
            limits.warnings.insert(warning.clone());
        }
        Some(setup.config)
    } else {
        None
    };
    if draft.proxy_tls.certificate.is_some() != draft.proxy_tls.key.is_some() {
        return Err(placed
            .invalid("proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе"));
    }
    let proxy_tls = if draft.proxy_tls.on.unwrap_or(false) {
        let source = &draft.proxy_tls;
        let (tls12, tls13) = source.protocols.unwrap_or((true, true));
        let request = crate::tls::ClientTlsRequest {
            // Имя по умолчанию — адрес backend из auth_http — известен только
            // на соединении; build_client_config его не использует.
            name: source.name.clone().unwrap_or_default(),
            server_name: source.server_name.unwrap_or(false),
            verify: source.verify.unwrap_or(true),
            trusted: source.trusted_ca.clone(),
            tls12,
            tls13,
            client_cert: source.certificate.clone(),
            client_key: source.key.clone(),
            session_reuse: source.session_reuse.unwrap_or(true),
            ciphers: source.ciphers.clone(),
            crl: source.crl.clone(),
            http2: false,
            // Почтовые протоколы не используют ALPN, поэтому его не предлагаем.
            alpn: Some(Vec::new()),
            owner: crate::tls::TlsClientOwner::Mail,
        };
        let config =
            crate::tls::build_client_config(&request).map_err(|message| placed.invalid(message))?;
        Some(Arc::new(crate::mail::MailProxyTls {
            config: Arc::new(config),
            name: source.name.clone(),
            verify: request.verify,
            mtls: source.certificate.is_some(),
        }))
    } else {
        None
    };
    Ok(Session {
        protocol,
        auth: auth_endpoint,
        auth_path: auth.path.clone(),
        auth_timeout: draft
            .auth_timeout
            .unwrap_or_else(|| Duration::from_secs(60)),
        command_timeout: draft
            .command_timeout
            .unwrap_or_else(|| Duration::from_secs(60)),
        proxy_timeout: draft
            .proxy_timeout
            .unwrap_or_else(|| Duration::from_secs(600)),
        greeting_delay: draft.smtp_greeting_delay.unwrap_or(Duration::ZERO),
        max_errors: draft.max_errors.unwrap_or(5),
        starttls,
        tls,
        client_auth: verify_client != crate::tls::ClientVerify::Off,
        proxy_tls,
        proxy_protocol_out: draft.proxy_protocol.unwrap_or(false),
        xclient: draft.xclient.unwrap_or(true),
        proxy_smtp_auth: draft.proxy_smtp_auth.unwrap_or(false),
        proxy_pass_error_message: draft.proxy_pass_error_message.unwrap_or(false),
        server_name: draft.server_name.clone(),
        capabilities,
        smtp_auth: draft
            .smtp_auth
            .unwrap_or(crate::mail::MAIL_AUTH_PLAIN | crate::mail::MAIL_AUTH_LOGIN),
        pop3_auth: draft.pop3_auth.unwrap_or(crate::mail::MAIL_AUTH_PLAIN),
        imap_auth: draft.imap_auth.unwrap_or(crate::mail::MAIL_AUTH_PLAIN),
        auth_http_headers: draft.auth_headers.clone(),
        auth_http_pass_client_cert: draft.auth_pass_client_cert.unwrap_or(false),
        real_ip_from: draft.real_ip_from.clone(),
    })
}

/// Build the `auth_http` target for one mail server. Literal IPs and the
/// legacy `localhost` alias never query DNS. A hostname uses the asynchronous
/// resolver when one is effective for this server (no OS lookup happens at
/// configuration time); without a `resolver` the startup OS resolution is
/// kept, collecting every address (IPv4 first) for rotation/fallback.
fn finish_mail_auth(
    auth: &MailAuth,
    resolver: Option<&Arc<crate::dns::Resolver>>,
    placed: &Placed,
) -> Result<AuthEndpoint, ConfigError> {
    if let Some(ip) = auth.ip {
        let mut endpoint = AuthEndpoint::literal(auth.host.clone(), auth.port, ip);
        // Keep the effective configuration visible, even though a literal
        // target never consults the resolver.
        endpoint.resolver = resolver.cloned();
        return Ok(endpoint);
    }
    let Some(name) = auth.name.as_ref() else {
        return Err(placed.invalid("auth_http: адрес"));
    };
    if let Some(resolver) = resolver {
        return Ok(AuthEndpoint::dynamic(
            auth.host.clone(),
            auth.port,
            name.clone(),
            Arc::clone(resolver),
        ));
    }
    let addrs = os_resolve_host(name, auth.port)
        .map_err(|err| placed.invalid(format!("auth_http: не удалось разрешить {name}: {err}")))?;
    if addrs.is_empty() {
        return Err(placed.invalid(format!("auth_http: имя {name} не разрешается в адрес")));
    }
    Ok(AuthEndpoint::static_host(
        auth.host.clone(),
        auth.port,
        name.clone(),
        addrs,
    ))
}

fn parse_mail_server_name(args: &[String], placed: &Placed) -> Result<String, ConfigError> {
    let name = one_string(args, placed)?;
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !ok {
        return Err(placed.invalid("server_name"));
    }
    Ok(name)
}

fn known_directive(name: &str) -> bool {
    matches!(
        name,
        "worker_shutdown_timeout"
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

#[derive(Clone)]
struct ExtraDraft {
    autoindex: Option<bool>,
    exact_size: Option<bool>,
    localtime: Option<bool>,
    format: Option<IndexFormat>,
    autoindex_local: bool,
    exact_size_local: bool,
    localtime_local: bool,
    format_local: bool,
    random_index: Option<bool>,
    stub_status: bool,
    empty_gif: bool,
    browser: crate::extra::BrowserDraft,
    browser_inherited: crate::extra::Browser,
    referers: Option<Referers>,
    referers_local: bool,
    secure: Option<String>,
    secure_link: Option<vars::Template>,
    secure_link_md5: Option<vars::Template>,
    secure_secret_local: bool,
    secure_link_local: bool,
    secure_link_md5_local: bool,
    userid_mode: Option<UseridMode>,
    userid_name: Option<String>,
    userid_path: Option<String>,
    userid_domain: Option<Option<String>>,
    userid_expires: Option<UseridExpiry>,
    userid_service: Option<u64>,
    dav: Option<DavMethods>,
    dav_access: Option<crate::extra::DavAccess>,
    dav_access_local: bool,
    create_parents: Option<bool>,
    min_delete_depth: Option<u32>,
    flv: bool,
    mp4: bool,
    mp4_key_frame: Option<bool>,
    image: Option<ImageFilter>,
    image_sharpen: Option<u32>,
    image_sharpen_local: bool,
    image_interlace: Option<bool>,
    image_interlace_local: bool,
    image_transparency: Option<bool>,
    image_transparency_local: bool,
    jpeg_quality: Option<u8>,
    jpeg_quality_local: bool,
    webp_quality: Option<u8>,
    webp_quality_local: bool,
    xslt: Vec<PathBuf>,
    xslt_local: bool,
    xslt_params: Vec<XsltParam>,
    xslt_types: Option<Vec<String>>,
    xslt_last_modified: Option<bool>,
    xslt_last_modified_local: bool,
    xml_entities: Option<String>,
    xml_entities_local: bool,
    geo_country: Option<MarkedPath>,
    geo_city: Option<MarkedPath>,
    geo_org: Option<MarkedPath>,
    geo_proxy: Vec<crate::access::Net>,
    geo_proxy_recursive: Option<bool>,
    geo_proxy_recursive_local: bool,
    /// Эффективные http/server/location OTel-значения (наследуются клоном).
    otel: OtelLevel,
    otel_trace_local: bool,
    otel_context_local: bool,
    otel_name_local: bool,
    otel_attrs_local: bool,
    /// Http-уровень.
    otel_service: Option<String>,
    otel_resource: Vec<(String, String)>,
    otel_exporter: Option<OtelExporter>,
    otel_present: bool,
}

#[derive(Clone)]
struct MarkedPath {
    path: PathBuf,
    file: String,
    line: usize,
}

fn fresh_extra() -> ExtraDraft {
    ExtraDraft {
        autoindex: None,
        exact_size: None,
        localtime: None,
        format: None,
        autoindex_local: false,
        exact_size_local: false,
        localtime_local: false,
        format_local: false,
        random_index: None,
        stub_status: false,
        empty_gif: false,
        browser: crate::extra::BrowserDraft::default(),
        browser_inherited: crate::extra::Browser::default(),
        referers: None,
        referers_local: false,
        secure: None,
        secure_link: None,
        secure_link_md5: None,
        secure_secret_local: false,
        secure_link_local: false,
        secure_link_md5_local: false,
        userid_mode: None,
        userid_name: None,
        userid_path: None,
        userid_domain: None,
        userid_expires: None,
        userid_service: None,
        dav: None,
        dav_access: None,
        dav_access_local: false,
        create_parents: None,
        min_delete_depth: None,
        flv: false,
        mp4: false,
        mp4_key_frame: None,
        image: None,
        image_sharpen: None,
        image_sharpen_local: false,
        image_interlace: None,
        image_interlace_local: false,
        image_transparency: None,
        image_transparency_local: false,
        jpeg_quality: None,
        jpeg_quality_local: false,
        webp_quality: None,
        webp_quality_local: false,
        xslt: Vec::new(),
        xslt_local: false,
        xslt_params: Vec::new(),
        xslt_types: None,
        xslt_last_modified: None,
        xslt_last_modified_local: false,
        xml_entities: None,
        xml_entities_local: false,
        geo_country: None,
        geo_city: None,
        geo_org: None,
        geo_proxy: Vec::new(),
        geo_proxy_recursive: None,
        geo_proxy_recursive_local: false,
        otel: OtelLevel::default(),
        otel_trace_local: false,
        otel_context_local: false,
        otel_name_local: false,
        otel_attrs_local: false,
        otel_service: None,
        otel_resource: Vec::new(),
        otel_exporter: None,
        otel_present: false,
    }
}

fn child_extra(parent: &ExtraDraft) -> ExtraDraft {
    let mut child = parent.clone();
    child.browser_inherited = parent.browser.resolve(&parent.browser_inherited);
    child.browser = crate::extra::BrowserDraft::default();
    child.referers_local = false;
    child.autoindex_local = false;
    child.exact_size_local = false;
    child.localtime_local = false;
    child.format_local = false;
    child.secure_secret_local = false;
    child.secure_link_local = false;
    child.secure_link_md5_local = false;
    child.dav_access_local = false;
    child.image_sharpen_local = false;
    child.image_interlace_local = false;
    child.image_transparency_local = false;
    child.jpeg_quality_local = false;
    child.webp_quality_local = false;
    child.geo_proxy_recursive_local = false;
    child.xslt_local = false;
    child.xslt_last_modified_local = false;
    child.xml_entities_local = false;
    child.otel_trace_local = false;
    child.otel_context_local = false;
    child.otel_name_local = false;
    child.otel_attrs_local = false;
    child
}

fn finish_extra(draft: &ExtraDraft) -> Extra {
    let secure_link = if draft.secure.is_some() {
        None
    } else {
        match (&draft.secure_link, &draft.secure_link_md5) {
            (Some(expires), Some(md5)) => Some(crate::extra::SecureLink {
                expires: expires.clone(),
                md5: md5.clone(),
            }),
            _ => None,
        }
    };
    let image_sharpen = draft.image_sharpen.unwrap_or(0);
    let image_options = crate::extra::ImageOptions {
        sharpen: image_sharpen,
    };
    Extra {
        autoindex: draft.autoindex.unwrap_or(false),
        exact_size: draft.exact_size.unwrap_or(true),
        localtime: draft.localtime.unwrap_or(false),
        format: draft.format.unwrap_or(IndexFormat::Html),
        random_index: draft.random_index.unwrap_or(false),
        stub_status: draft.stub_status,
        empty_gif: draft.empty_gif,
        browser: draft.browser.resolve(&draft.browser_inherited),
        referers: draft.referers.clone(),
        secure: draft.secure.clone(),
        secure_link,
        userid: Userid {
            mode: draft.userid_mode.unwrap_or(UseridMode::Off),
            name: draft
                .userid_name
                .clone()
                .unwrap_or_else(|| "uid".to_string()),
            path: draft.userid_path.clone().unwrap_or_else(|| "/".to_string()),
            domain: draft.userid_domain.clone().unwrap_or(None),
            expires: draft.userid_expires.unwrap_or(UseridExpiry::Off),
            service: draft.userid_service,
        },
        dav: draft.dav.unwrap_or_default(),
        dav_access: draft.dav_access.unwrap_or_default(),
        create_parents: draft.create_parents.unwrap_or(false),
        min_delete_depth: draft.min_delete_depth.unwrap_or(0),
        flv: draft.flv,
        mp4: draft.mp4,
        mp4_key_frame: draft.mp4_key_frame.unwrap_or(false),
        image: draft
            .image
            .unwrap_or(ImageFilter::Off)
            .with_options(image_options),
        image_sharpen,
        jpeg_quality: draft.jpeg_quality.unwrap_or(75),
        webp_quality: draft.webp_quality.unwrap_or(80),
        image_interlace: draft.image_interlace.unwrap_or(false),
        image_transparency: draft.image_transparency.unwrap_or(true),
        xslt: draft.xslt.clone(),
        xslt_params: draft.xslt_params.clone(),
        xslt_types: draft
            .xslt_types
            .clone()
            .unwrap_or_else(|| vec!["text/xml".to_string()]),
        xslt_last_modified: draft.xslt_last_modified.unwrap_or(false),
        xml_entities: draft.xml_entities.clone(),
        trace: draft.otel.clone(),
    }
}

fn is_extra_directive(name: &str) -> bool {
    matches!(
        name,
        "autoindex"
            | "autoindex_exact_size"
            | "autoindex_localtime"
            | "autoindex_format"
            | "random_index"
            | "stub_status"
            | "empty_gif"
            | "modern_browser"
            | "ancient_browser"
            | "modern_browser_value"
            | "ancient_browser_value"
            | "valid_referers"
            | "secure_link_secret"
            | "secure_link"
            | "secure_link_md5"
            | "userid"
            | "userid_name"
            | "userid_path"
            | "userid_domain"
            | "userid_expires"
            | "userid_service"
            | "userid_flags"
            | "userid_mark"
            | "userid_p3p"
            | "dav_methods"
            | "dav_access"
            | "create_full_put_path"
            | "min_delete_depth"
            | "flv"
            | "mp4"
            | "mp4_start_key_frame"
            | "mp4_limit_rate"
            | "mp4_limit_rate_after"
            | "image_filter"
            | "image_filter_jpeg_quality"
            | "image_filter_interlace"
            | "image_filter_sharpen"
            | "image_filter_transparency"
            | "image_filter_webp_quality"
            | "xslt_stylesheet"
            | "xslt_param"
            | "xslt_string_param"
            | "xslt_types"
            | "xslt_last_modified"
            | "xml_external_entities"
            | "xml_entities"
            | "geoip_country"
            | "geoip_city"
            | "geoip_org"
            | "geoip_proxy"
            | "geoip_proxy_recursive"
            | "otel_trace"
            | "otel_trace_context"
            | "otel_service_name"
            | "otel_span_name"
            | "otel_span_attr"
            | "otel_resource_attr"
            | "otel_exporter"
    )
}

fn apply_extra(
    name: &str,
    args: &[String],
    placed: &Placed,
    at: ExtraAt,
    base: &Path,
    known: &HashSet<String>,
    draft: &mut ExtraDraft,
) -> Result<(), ConfigError> {
    let at_http = matches!(at, ExtraAt::Http);
    let in_location = matches!(at, ExtraAt::Location);
    if !in_location
        && matches!(
            name,
            "random_index"
                | "stub_status"
                | "empty_gif"
                | "secure_link_secret"
                | "flv"
                | "mp4"
                | "image_filter"
        )
    {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    }
    if at_http && name == "valid_referers" {
        return Err(placed.invalid("директива valid_referers не в этом блоке"));
    }
    if !at_http && http_only_extra(name) {
        if extra_unready(name) {
            return Err(placed.invalid(format!("{name}: ещё не принимается")));
        }
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    }
    match name {
        "autoindex" => {
            if draft.autoindex_local {
                return Err(placed.invalid("autoindex повторяется"));
            }
            draft.autoindex = Some(on_off(args, placed, name)?);
            draft.autoindex_local = true;
        }
        "autoindex_exact_size" => {
            if draft.exact_size_local {
                return Err(placed.invalid("autoindex_exact_size повторяется"));
            }
            draft.exact_size = Some(on_off(args, placed, name)?);
            draft.exact_size_local = true;
        }
        "autoindex_localtime" => {
            if draft.localtime_local {
                return Err(placed.invalid("autoindex_localtime повторяется"));
            }
            draft.localtime = Some(on_off(args, placed, name)?);
            draft.localtime_local = true;
        }
        "autoindex_format" => {
            if draft.format_local {
                return Err(placed.invalid("autoindex_format повторяется"));
            }
            draft.format = Some(parse_index_format(args, placed)?);
            draft.format_local = true;
        }
        "random_index" => draft.random_index = Some(on_off(args, placed, name)?),
        "stub_status" => {
            if !args.is_empty() {
                return Err(placed.invalid("stub_status"));
            }
            draft.stub_status = true;
        }
        "empty_gif" => {
            if !args.is_empty() {
                return Err(placed.invalid("empty_gif"));
            }
            draft.empty_gif = true;
        }
        "modern_browser" => {
            draft.browser.modern_set = true;
            match args {
                [one] if one == "unlisted" => {
                    draft.browser.modern_unlisted = true;
                }
                [browser, version] => {
                    let browser = crate::extra::BrowserName::parse(browser).ok_or_else(|| {
                        placed.invalid(format!("modern_browser: неизвестный браузер {browser}"))
                    })?;
                    let version = crate::extra::parse_version_arg(version).ok_or_else(|| {
                        placed.invalid(format!("modern_browser: версия {version}"))
                    })?;
                    draft
                        .browser
                        .modern
                        .push(crate::extra::ModernBrowser { browser, version });
                }
                _ => return Err(placed.invalid("modern_browser: браузер и версия или unlisted")),
            }
        }
        "ancient_browser" => {
            if args.is_empty() {
                return Err(placed.invalid("ancient_browser"));
            }
            draft.browser.ancient_set = true;
            for arg in args {
                if arg == "netscape4" {
                    draft.browser.netscape4 = true;
                } else {
                    draft.browser.ancient.push(arg.clone());
                }
            }
        }
        "modern_browser_value" => {
            draft.browser.modern_value = Some(one_string(args, placed)?);
        }
        "ancient_browser_value" => {
            draft.browser.ancient_value = Some(one_string(args, placed)?);
        }
        "valid_referers" => {
            if !draft.referers_local {
                draft.referers = Some(Referers::default());
                draft.referers_local = true;
            }
            let Some(rules) = draft.referers.as_mut() else {
                return Err(placed.invalid("valid_referers"));
            };
            parse_referers(args, placed, rules)?;
        }
        "secure_link_secret" => {
            if draft.secure_secret_local {
                return Err(placed.invalid("secure_link_secret повторяется"));
            }
            if draft.secure_link_local || draft.secure_link_md5_local {
                return Err(
                    placed.invalid("secure_link_secret вместе с secure_link/secure_link_md5")
                );
            }
            let secret = one_string(args, placed)?;
            reject_var_path(&secret, placed, name)?;
            if secret.is_empty() || secret.bytes().any(|byte| byte.is_ascii_control()) {
                return Err(placed.invalid("secure_link_secret"));
            }
            draft.secure = Some(secret);
            draft.secure_secret_local = true;
            // В nginx секрет в этом контексте вытесняет унаследованную
            // современную пару, но не смешивается с ней на одном уровне.
            draft.secure_link = None;
            draft.secure_link_md5 = None;
        }
        "secure_link" => {
            if draft.secure_link_local {
                return Err(placed.invalid("secure_link повторяется"));
            }
            if draft.secure_secret_local {
                return Err(placed.invalid("secure_link вместе с secure_link_secret"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("secure_link: одно выражение")),
            };
            if text.is_empty() {
                return Err(placed.invalid("secure_link: пустое выражение"));
            }
            let template = vars::parse_template(&text, false, known)
                .map_err(|err| placed.invalid(format!("secure_link: {err}")))?;
            draft.secure_link = Some(template);
            draft.secure_link_local = true;
            // Современная пара перекрывает унаследованный secure_link_secret.
            draft.secure = None;
        }
        "secure_link_md5" => {
            if draft.secure_link_md5_local {
                return Err(placed.invalid("secure_link_md5 повторяется"));
            }
            if draft.secure_secret_local {
                return Err(placed.invalid("secure_link_md5 вместе с secure_link_secret"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("secure_link_md5: одно выражение")),
            };
            if text.is_empty() {
                return Err(placed.invalid("secure_link_md5: пустое выражение"));
            }
            let template = vars::parse_template(&text, false, known)
                .map_err(|err| placed.invalid(format!("secure_link_md5: {err}")))?;
            draft.secure_link_md5 = Some(template);
            draft.secure_link_md5_local = true;
            draft.secure = None;
        }
        "userid" => draft.userid_mode = Some(parse_userid_mode(args, placed)?),
        "userid_name" => draft.userid_name = Some(userid_name_token(args, placed, name)?),
        "userid_path" => draft.userid_path = Some(cookie_path(args, placed)?),
        "userid_domain" => draft.userid_domain = Some(cookie_domain(args, placed)?),
        "userid_expires" => draft.userid_expires = Some(parse_userid_expires(args, placed)?),
        "userid_service" => {
            let text = one_string(args, placed)?;
            let value: u64 = text
                .parse()
                .map_err(|_| placed.invalid(format!("не число ({text})")))?;
            draft.userid_service = Some(value);
        }
        "userid_flags" | "userid_mark" | "userid_p3p" => {
            return Err(placed.invalid(format!("{name}: ещё не принимается")));
        }
        "dav_methods" => draft.dav = Some(parse_dav_methods(args, placed)?),
        "dav_access" => {
            if draft.dav_access_local {
                return Err(placed.invalid("dav_access повторяется"));
            }
            draft.dav_access = Some(
                crate::extra::DavAccess::parse(args).map_err(|()| placed.invalid("dav_access"))?,
            );
            draft.dav_access_local = true;
        }
        "create_full_put_path" => draft.create_parents = Some(on_off(args, placed, name)?),
        "min_delete_depth" => draft.min_delete_depth = Some(one_u32(args, placed)?),
        "flv" => {
            if !args.is_empty() {
                return Err(placed.invalid("flv"));
            }
            draft.flv = true;
        }
        "mp4" => {
            if !args.is_empty() {
                return Err(placed.invalid("mp4"));
            }
            draft.mp4 = true;
        }
        "mp4_start_key_frame" => draft.mp4_key_frame = Some(on_off(args, placed, name)?),
        "mp4_limit_rate" | "mp4_limit_rate_after" => {
            return Err(placed.invalid(format!("{name}: ещё не принимается")));
        }
        "image_filter" => draft.image = Some(parse_image_filter(args, placed)?),
        "image_filter_jpeg_quality" => {
            if draft.jpeg_quality_local {
                return Err(placed.invalid("image_filter_jpeg_quality повторяется"));
            }
            let quality = one_u32(args, placed)?;
            if !(1..=100).contains(&quality) {
                return Err(placed.invalid("image_filter_jpeg_quality"));
            }
            draft.jpeg_quality = Some(u8::try_from(quality).map_err(|_| placed.invalid(name))?);
            draft.jpeg_quality_local = true;
        }
        "image_filter_interlace" => {
            if draft.image_interlace_local {
                return Err(placed.invalid("image_filter_interlace повторяется"));
            }
            draft.image_interlace = Some(on_off(args, placed, name)?);
            draft.image_interlace_local = true;
        }
        "image_filter_sharpen" => {
            if draft.image_sharpen_local {
                return Err(placed.invalid("image_filter_sharpen повторяется"));
            }
            let text = match args {
                [text] => text,
                _ => return Err(placed.invalid("image_filter_sharpen: нужен один аргумент")),
            };
            let sharp = parse_image_sharpen(text).map_err(|()| {
                placed.invalid(format!(
                    "image_filter_sharpen: процент 0..=4294967295 ({text})"
                ))
            })?;
            draft.image_sharpen = Some(sharp);
            draft.image_sharpen_local = true;
        }
        "image_filter_transparency" => {
            if draft.image_transparency_local {
                return Err(placed.invalid("image_filter_transparency повторяется"));
            }
            draft.image_transparency = Some(on_off(args, placed, name)?);
            draft.image_transparency_local = true;
        }
        "image_filter_webp_quality" => {
            if draft.webp_quality_local {
                return Err(placed.invalid("image_filter_webp_quality повторяется"));
            }
            let text = one_string(args, placed)?;
            let quality = parse_u32(&text).map_err(|_| {
                placed.invalid(format!("image_filter_webp_quality: не число ({text})"))
            })?;
            if !(1..=100).contains(&quality) {
                return Err(placed.invalid("image_filter_webp_quality"));
            }
            draft.webp_quality = Some(u8::try_from(quality).map_err(|_| placed.invalid(name))?);
            draft.webp_quality_local = true;
        }
        "xslt_stylesheet" => {
            let path = stylesheet_file(base, &one_string(args, placed)?, placed)?;
            if !draft.xslt_local {
                draft.xslt.clear();
                draft.xslt_local = true;
            }
            draft.xslt.push(path);
        }
        "xslt_param" | "xslt_string_param" => {
            let (param_name, value) = parse_xslt_param(args, placed, known)?;
            if let Some(slot) = draft
                .xslt_params
                .iter_mut()
                .find(|item| item.name == param_name)
            {
                slot.value = value;
            } else {
                draft.xslt_params.push(XsltParam {
                    name: param_name,
                    value,
                });
            }
        }
        "xslt_types" => draft.xslt_types = Some(parse_xslt_types(args, placed)?),
        "xslt_last_modified" => {
            if draft.xslt_last_modified_local {
                return Err(placed.invalid("xslt_last_modified повторяется"));
            }
            draft.xslt_last_modified = Some(on_off(args, placed, name)?);
            draft.xslt_last_modified_local = true;
        }
        "xml_external_entities" => {
            let value = one_string(args, placed)?;
            if value == "on" {
                return Err(placed.invalid("xml_external_entities on не принимается"));
            }
            if value != "off" {
                return Err(placed.invalid("xml_external_entities: on или off"));
            }
        }
        "xml_entities" => {
            if draft.xml_entities_local {
                return Err(placed.invalid("xml_entities повторяется"));
            }
            let path = one_string(args, placed)?;
            draft.xml_entities = Some(xml_entities_file(base, &path, placed)?);
            draft.xml_entities_local = true;
        }
        "geoip_country" => {
            draft.geo_country = Some(mmdb_path(
                base,
                args,
                placed,
                name,
                draft.geo_country.is_some(),
            )?);
        }
        "geoip_city" => {
            draft.geo_city = Some(mmdb_path(
                base,
                args,
                placed,
                name,
                draft.geo_city.is_some(),
            )?);
        }
        "geoip_org" => {
            draft.geo_org = Some(mmdb_path(
                base,
                args,
                placed,
                name,
                draft.geo_org.is_some(),
            )?);
        }
        "geoip_proxy" => {
            let text = one_string(args, placed)?;
            let net = crate::access::parse_net(&text)
                .map_err(|_| placed.invalid("geoip_proxy: адрес"))?;
            draft.geo_proxy.push(net);
        }
        "geoip_proxy_recursive" => {
            if draft.geo_proxy_recursive_local {
                return Err(placed.invalid("geoip_proxy_recursive повторяется"));
            }
            draft.geo_proxy_recursive = Some(on_off(args, placed, name)?);
            draft.geo_proxy_recursive_local = true;
        }
        "otel_trace" => {
            if draft.otel_trace_local {
                return Err(placed.invalid("otel_trace повторяется"));
            }
            let text = one_string(args, placed)?;
            let template =
                vars::parse_template(&text, false, known).map_err(|err| placed.invalid(err))?;
            draft.otel.trace = Some(template);
            draft.otel.present = true;
            draft.otel_trace_local = true;
            draft.otel_present = true;
        }
        "otel_trace_context" => {
            if draft.otel_context_local {
                return Err(placed.invalid("otel_trace_context повторяется"));
            }
            let text = one_string(args, placed)?;
            let mode = TraceContextMode::parse(&text).ok_or_else(|| {
                placed.invalid("otel_trace_context: ignore, extract, inject или propagate")
            })?;
            draft.otel.context = mode;
            draft.otel.present = true;
            draft.otel_context_local = true;
            draft.otel_present = true;
        }
        "otel_service_name" => {
            if draft.otel_service.is_some() {
                return Err(placed.invalid("otel_service_name повторяется"));
            }
            draft.otel_service = Some(otel_literal(args, placed, name)?);
            draft.otel_present = true;
        }
        "otel_span_name" => {
            if draft.otel_name_local {
                return Err(placed.invalid("otel_span_name повторяется"));
            }
            let text = one_string(args, placed)?;
            draft.otel.span_name = Some(otel_template(&text, placed, known)?);
            draft.otel.present = true;
            draft.otel_name_local = true;
            draft.otel_present = true;
        }
        "otel_span_attr" => {
            if !draft.otel_attrs_local {
                draft.otel.span_attrs.clear();
                draft.otel_attrs_local = true;
            }
            if draft.otel.span_attrs.len() >= crate::otel::config::MAX_SPAN_ATTRS {
                return Err(placed.invalid("otel_span_attr: больше 64 директив"));
            }
            push_otel_attr(
                &mut draft.otel.span_attrs,
                args,
                placed,
                known,
                "otel_span_attr",
            )?;
            draft.otel.present = true;
            draft.otel_present = true;
        }
        "otel_resource_attr" => {
            let (attr_name, value) = otel_literals(args, placed, name)?;
            if draft.otel_resource.len() >= crate::otel::config::MAX_RESOURCE_ATTRS
                && !draft
                    .otel_resource
                    .iter()
                    .any(|(name, _)| name == &attr_name)
            {
                return Err(placed.invalid("otel_resource_attr: больше 64 атрибутов"));
            }
            if let Some(slot) = draft
                .otel_resource
                .iter_mut()
                .find(|(existing, _)| existing == &attr_name)
            {
                slot.1 = value;
            } else {
                draft.otel_resource.push((attr_name, value));
            }
            draft.otel_present = true;
        }
        "otel_exporter" => {
            return Err(placed.invalid("otel_exporter: блок"));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

enum ExtraAt {
    Http,
    Server,
    Location,
}

fn http_only_extra(name: &str) -> bool {
    matches!(
        name,
        "geoip_country"
            | "geoip_city"
            | "geoip_org"
            | "geoip_proxy"
            | "geoip_proxy_recursive"
            | "otel_service_name"
            | "otel_resource_attr"
            | "otel_exporter"
    )
}

fn extra_unready(_name: &str) -> bool {
    false
}

fn mmdb_path(
    base: &Path,
    args: &[String],
    placed: &Placed,
    name: &str,
    already: bool,
) -> Result<MarkedPath, ConfigError> {
    if already {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    let text = one_string(args, placed)?;
    if text.is_empty()
        || text.contains('$')
        || text.contains("://")
        || text
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(placed.invalid(format!("{name}: путь")));
    }
    let raw = Path::new(&text);
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if !joined.is_file() {
        return Err(placed.invalid(format!("{name}: нет файла")));
    }
    Ok(MarkedPath {
        path: joined,
        file: placed.file.clone(),
        line: placed.line,
    })
}

fn otel_literal(args: &[String], placed: &Placed, name: &str) -> Result<String, ConfigError> {
    let text = one_string(args, placed)?;
    if text.is_empty()
        || text.contains('$')
        || text
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
        || text.len() > 128
    {
        return Err(placed.invalid(name));
    }
    Ok(text)
}

fn otel_template(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::vars::Template, ConfigError> {
    if secret_var(text) {
        return Err(placed.invalid("otel_span_name/otel_span_attr: запрещённая переменная"));
    }
    vars::parse_template(text, false, known).map_err(|err| placed.invalid(err))
}

/// Запрещённые источники секретов/сырого query для `otel_span_name` и
/// `otel_span_attr` (политика секретов TRACE-001).
fn otel_forbidden_var(name: &str) -> bool {
    matches!(
        name,
        "http_authorization"
            | "http_proxy_authorization"
            | "http_cookie"
            | "sent_http_set_cookie"
            | "args"
            | "query_string"
            | "request_uri"
            | "is_args"
    ) || name.starts_with("arg_")
}

fn secret_var(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'$' {
            index += 1;
            continue;
        }
        index += 1;
        let name = if bytes.get(index) == Some(&b'{') {
            index += 1;
            let start = index;
            while index < bytes.len() && bytes[index] != b'}' {
                index += 1;
            }
            let name = &text[start..index];
            if index < bytes.len() {
                index += 1;
            }
            name
        } else {
            let start = index;
            while index < bytes.len()
                && (bytes[index].is_ascii_alphanumeric() || bytes[index] == b'_')
            {
                index += 1;
            }
            &text[start..index]
        };
        if otel_forbidden_var(name) {
            return true;
        }
    }
    false
}

fn push_otel_attr(
    slot: &mut Vec<OtelSpanAttr>,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    directive: &str,
) -> Result<(), ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid(directive));
    };
    if !otel_attr_name(name) {
        return Err(placed.invalid(directive));
    }
    let template = otel_template(value, placed, known)?;
    // Повторы имени допустимы и сохраняют порядок.
    slot.push(OtelSpanAttr {
        name: name.clone(),
        value: template,
    });
    Ok(())
}

fn otel_attr_name(name: &str) -> bool {
    crate::otel::config::valid_attr_name(name)
}

/// `otel_resource_attr name value`: оба аргумента — литералы; переменные не
/// раскрываются. Имя и значение проверяются статически.
fn otel_literals(
    args: &[String],
    placed: &Placed,
    directive: &str,
) -> Result<(String, String), ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid(directive));
    };
    if !otel_attr_name(name)
        || value.len() > crate::otel::config::MAX_ATTR_VALUE
        || value
            .bytes()
            .any(|byte| byte == 0 || byte.is_ascii_control())
        || value.to_ascii_lowercase().contains("authorization:")
        || value.to_ascii_lowercase().contains("cookie:")
        || value.to_ascii_lowercase().contains("bearer ")
    {
        return Err(placed.invalid(directive));
    }
    Ok((name.clone(), value.clone()))
}

fn parse_otel_exporter(
    body: &[Stmt],
    base: &Path,
    placed: &Placed,
) -> Result<OtelExporter, ConfigError> {
    let mut endpoint = None;
    let mut ca = None;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut header_bytes = 0usize;
    let mut interval = crate::otel::config::DEFAULT_INTERVAL;
    let mut batch_size = crate::otel::config::DEFAULT_BATCH_SIZE;
    let mut batch_count = crate::otel::config::DEFAULT_BATCH_COUNT;
    let mut interval_set = false;
    let mut batch_size_set = false;
    let mut batch_count_set = false;
    for stmt in body {
        let at = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(at.invalid("otel_exporter: неизвестный блок"));
        };
        match name.as_str() {
            "endpoint" => {
                if endpoint.is_some() {
                    return Err(at.invalid("otel_exporter: endpoint повторяется"));
                }
                endpoint = Some(parse_otel_endpoint(&one_string(args, &at)?, &at)?);
            }
            "trusted_certificate" => {
                if ca.is_some() {
                    return Err(at.invalid("otel_exporter: trusted_certificate повторяется"));
                }
                let text = one_string(args, &at)?;
                if text.is_empty() || text.contains('$') {
                    return Err(at.invalid("otel_exporter: trusted_certificate"));
                }
                let raw = Path::new(&text);
                let path = if raw.is_absolute() {
                    raw.to_path_buf()
                } else {
                    base.join(raw)
                };
                ca = Some(
                    crate::otel::config::load_trusted_certificate(&path)
                        .map_err(|err| at.invalid(format!("otel_exporter: {err}")))?,
                );
            }
            "header" => {
                let [raw_name, value] = args.as_slice() else {
                    return Err(at.invalid("otel_exporter: header name value"));
                };
                if headers.len() >= crate::otel::config::MAX_HEADERS {
                    return Err(at.invalid("otel_exporter: больше 16 header"));
                }
                let name = raw_name.to_ascii_lowercase();
                if !crate::otel::config::valid_grpc_header_name(&name)
                    || !crate::otel::config::valid_grpc_header_value(value)
                {
                    return Err(at.invalid("otel_exporter: header"));
                }
                header_bytes = header_bytes.saturating_add(value.len());
                if header_bytes > crate::otel::config::MAX_HEADERS_BYTES {
                    return Err(at.invalid("otel_exporter: header больше 8192 байт"));
                }
                headers.push((name, value.clone()));
            }
            "interval" => {
                if interval_set {
                    return Err(at.invalid("otel_exporter: interval повторяется"));
                }
                let text = one_string(args, &at)?;
                let value = parse_otel_duration(&text)
                    .ok_or_else(|| at.invalid("otel_exporter: interval 10ms..3600s"))?;
                if !(crate::otel::config::MIN_INTERVAL..=crate::otel::config::MAX_INTERVAL)
                    .contains(&value)
                {
                    return Err(at.invalid("otel_exporter: interval 10ms..3600s"));
                }
                interval = value;
                interval_set = true;
            }
            "batch_size" => {
                if batch_size_set {
                    return Err(at.invalid("otel_exporter: batch_size повторяется"));
                }
                let text = one_string(args, &at)?;
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(at.invalid("otel_exporter: batch_size 1..2048"));
                }
                let value: usize = text
                    .parse()
                    .map_err(|_| at.invalid("otel_exporter: batch_size 1..2048"))?;
                if !(1..=crate::otel::config::MAX_BATCH_SIZE).contains(&value) {
                    return Err(at.invalid("otel_exporter: batch_size 1..2048"));
                }
                batch_size = value;
                batch_size_set = true;
            }
            "batch_count" => {
                if batch_count_set {
                    return Err(at.invalid("otel_exporter: batch_count повторяется"));
                }
                let text = one_string(args, &at)?;
                if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(at.invalid("otel_exporter: batch_count 1..16"));
                }
                let value: usize = text
                    .parse()
                    .map_err(|_| at.invalid("otel_exporter: batch_count 1..16"))?;
                if !(1..=crate::otel::config::MAX_BATCH_COUNT).contains(&value) {
                    return Err(at.invalid("otel_exporter: batch_count 1..16"));
                }
                batch_count = value;
                batch_count_set = true;
            }
            other => return Err(at.invalid(format!("otel_exporter: неизвестный ключ {other}"))),
        }
    }
    let endpoint = endpoint.ok_or_else(|| placed.invalid("otel_exporter: нужен endpoint"))?;
    Ok(OtelExporter {
        endpoint,
        ca,
        headers,
        interval,
        batch_size,
        batch_count,
    })
}

fn parse_otel_endpoint(
    text: &str,
    placed: &Placed,
) -> Result<crate::trace::TraceEndpoint, ConfigError> {
    let bad = || placed.invalid("otel_exporter: адрес");
    if text.is_empty() || text.chars().any(|ch| ch.is_control() || ch.is_whitespace()) {
        return Err(bad());
    }
    let (https, rest) = if let Some(rest) = text.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = text.strip_prefix("http://") {
        (false, rest)
    } else {
        (false, text)
    };
    if rest.is_empty()
        || rest.contains(['@', '/', '?', '#'])
        || rest.chars().any(|ch| ch.is_control() || ch.is_whitespace())
    {
        return Err(bad());
    }
    let (host, port) = if let Some(inner) = rest.strip_prefix('[') {
        let (host, tail) = inner.split_once(']').ok_or_else(bad)?;
        if host.is_empty() || host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(bad());
        }
        let Some(raw) = tail.strip_prefix(':') else {
            return Err(bad());
        };
        (host.to_string(), parse_port(raw).ok_or_else(bad)?)
    } else {
        let Some((host, raw)) = rest.rsplit_once(':') else {
            return Err(bad());
        };
        if host.is_empty() || host.contains(':') || host.contains(['[', ']']) || raw.is_empty() {
            return Err(bad());
        }
        (host.to_string(), parse_port(raw).ok_or_else(bad)?)
    };
    if host.is_empty() || host.len() > 255 {
        return Err(bad());
    }
    Ok(crate::trace::TraceEndpoint {
        https,
        host,
        port,
        // Для OTLP/gRPC путь фиксирован в trace::transport; endpoint.path
        // транспортным helper'ом не используется.
        path: String::new(),
    })
}

/// nginx-время для `otel_exporter { interval ...; }`: один или несколько
/// компонентов (`10ms`, `5s`, `1h30m`); без единицы — секунды.
fn parse_otel_duration(text: &str) -> Option<Duration> {
    if text.is_empty() || !text.is_ascii() {
        return None;
    }
    let bytes = text.as_bytes();
    let mut index = 0usize;
    let mut millis: u128 = 0;
    while index < bytes.len() {
        let start = index;
        while index < bytes.len() && bytes[index].is_ascii_digit() {
            index += 1;
        }
        if start == index {
            return None;
        }
        let number: u128 = text[start..index].parse().ok()?;
        let factor: u128 = if text[index..].starts_with("ms") {
            index += 2;
            1
        } else if index < bytes.len() {
            let unit = bytes[index];
            index += 1;
            match unit {
                b's' => 1_000,
                b'm' => 60_000,
                b'h' => 3_600_000,
                b'd' => 86_400_000,
                b'w' => 604_800_000,
                b'M' => 2_592_000_000,
                b'y' => 31_536_000_000,
                _ => return None,
            }
        } else {
            // Как в nginx: число без суффикса — секунды.
            1_000
        };
        millis = millis.checked_add(number.checked_mul(factor)?)?;
        if millis > u128::from(u64::MAX) {
            return None;
        }
    }
    let millis = u64::try_from(millis).ok()?;
    Some(Duration::from_millis(millis))
}

fn parse_port(text: &str) -> Option<u16> {
    let port: u16 = text.parse().ok()?;
    if port == 0 {
        None
    } else {
        Some(port)
    }
}

fn parse_image_filter(args: &[String], placed: &Placed) -> Result<ImageFilter, ConfigError> {
    match args {
        [mode] if mode == "off" => Ok(ImageFilter::Off),
        [mode] if mode == "test" => Ok(ImageFilter::Test),
        [mode] if mode == "size" => Ok(ImageFilter::Size),
        [mode, degrees] if mode == "rotate" => match degrees.as_str() {
            "90" => Ok(ImageFilter::Rotate(90)),
            "180" => Ok(ImageFilter::Rotate(180)),
            "270" => Ok(ImageFilter::Rotate(270)),
            _ => Err(placed.invalid("image_filter")),
        },
        [mode, width, height] if mode == "resize" || mode == "crop" => {
            let width = side_px(width, placed)?;
            let height = side_px(height, placed)?;
            if mode == "resize" {
                Ok(ImageFilter::Resize { width, height })
            } else {
                Ok(ImageFilter::Crop { width, height })
            }
        }
        _ => Err(placed.invalid("image_filter")),
    }
}

/// `image_filter_sharpen percent`: как в nginx — неотрицательное целое без
/// верхней границы 1000 (документация nginx допускает > 100). Ограничение
/// только по ширине счётчика; знак и мусор отвергаются.
fn parse_image_sharpen(text: &str) -> Result<u32, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse::<u32>().map_err(|_| ())
}

fn side_px(text: &str, placed: &Placed) -> Result<u32, ConfigError> {
    let value = parse_u32(text).map_err(|_| placed.invalid("image_filter"))?;
    if (1..=4096).contains(&value) {
        Ok(value)
    } else {
        Err(placed.invalid("image_filter"))
    }
}

fn stylesheet_file(base: &Path, text: &str, placed: &Placed) -> Result<PathBuf, ConfigError> {
    let bad = || placed.invalid("xslt_stylesheet: путь");
    if text.is_empty()
        || text.bytes().any(|byte| byte == 0)
        || text.contains('$')
        || text.contains("://")
    {
        return Err(bad());
    }
    let raw = Path::new(text);
    if raw
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if joined
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let root = std::fs::canonicalize(base).map_err(|_| bad())?;
    let canon = std::fs::canonicalize(&joined).map_err(|_| bad())?;
    if !canon.is_file() || !canon.starts_with(&root) {
        return Err(bad());
    }
    Ok(canon)
}

const XML_ENTITIES_CAP: u64 = 1024 * 1024;

fn xml_entities_file(base: &Path, text: &str, placed: &Placed) -> Result<String, ConfigError> {
    let bad = || placed.invalid("xml_entities: путь");
    if text.is_empty()
        || text.bytes().any(|byte| byte == 0)
        || text.contains('$')
        || text.contains("://")
    {
        return Err(bad());
    }
    let raw = Path::new(text);
    if raw
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let joined = if raw.is_absolute() {
        raw.to_path_buf()
    } else {
        base.join(raw)
    };
    if joined
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(bad());
    }
    let root = std::fs::canonicalize(base).map_err(|_| bad())?;
    let canon = std::fs::canonicalize(&joined).map_err(|_| bad())?;
    if !canon.is_file() || !canon.starts_with(&root) {
        return Err(bad());
    }
    let meta = std::fs::metadata(&canon).map_err(|_| bad())?;
    if meta.len() > XML_ENTITIES_CAP {
        return Err(placed.invalid("xml_entities: файл больше 1 МиБ"));
    }
    let bytes =
        std::fs::read(&canon).map_err(|_| placed.invalid("xml_entities: файл не читается"))?;
    if bytes.len() as u64 > XML_ENTITIES_CAP {
        return Err(placed.invalid("xml_entities: файл больше 1 МиБ"));
    }
    let text =
        String::from_utf8(bytes).map_err(|_| placed.invalid("xml_entities: нужен UTF-8 DTD"))?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    if !crate::extra::xml_entities_valid(text) {
        return Err(
            placed.invalid("xml_entities: только внутренние ENTITY-объявления без SYSTEM/PUBLIC")
        );
    }
    Ok(text.to_string())
}

fn parse_xslt_param(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(String, crate::vars::Template), ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid("xslt_param"));
    };
    let ok = {
        let mut chars = name.chars();
        match chars.next() {
            Some(first) if first.is_ascii_alphabetic() || first == '_' => {
                chars.all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' || ch == '.')
                    && name.len() <= 64
            }
            _ => false,
        }
    };
    if !ok {
        return Err(placed.invalid("xslt_param"));
    }
    let value = vars::parse_template(value, false, known).map_err(|err| placed.invalid(err))?;
    Ok((name.clone(), value))
}

fn parse_xslt_types(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("xslt_types пуст"));
    }
    let mut out = Vec::new();
    for arg in args {
        let base = arg
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        if base.is_empty()
            || !base.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+')
            })
        {
            return Err(placed.invalid("xslt_types"));
        }
        if !out.iter().any(|item| item == &base) {
            out.push(base);
        }
    }
    Ok(out)
}

fn parse_index_format(args: &[String], placed: &Placed) -> Result<IndexFormat, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "html" => Ok(IndexFormat::Html),
        "json" => Ok(IndexFormat::Json),
        "xml" => Ok(IndexFormat::Xml),
        "jsonp" => Ok(IndexFormat::Jsonp),
        _ => Err(placed.invalid("autoindex_format: html, json, jsonp или xml")),
    }
}

fn parse_referers(
    args: &[String],
    placed: &Placed,
    rules: &mut Referers,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("valid_referers пуст"));
    }
    for arg in args {
        if arg.is_empty() {
            return Err(placed.invalid("valid_referers: пустой referer"));
        }
        match arg.as_str() {
            "none" => rules.none = true,
            "blocked" => rules.blocked = true,
            "server_names" => rules.server_names = true,
            _ => {
                if let Some(pattern) = arg.strip_prefix('~') {
                    if pattern.is_empty() {
                        return Err(placed.invalid("valid_referers: пустой regex"));
                    }
                    let compiled = regex::bytes::RegexBuilder::new(pattern)
                        .case_insensitive(true)
                        .size_limit(1 << 20)
                        .dfa_size_limit(1 << 20)
                        .build()
                        .map_err(|err| {
                            placed.invalid(format!("valid_referers: regex не разобран ({err})"))
                        })?;
                    rules.regex.push(crate::extra::RefererRegex {
                        pattern: pattern.to_string(),
                        compiled,
                    });
                    continue;
                }
                let (host_part, path) = match arg.find('/') {
                    Some(at) => (&arg[..at], Some(arg[at..].to_string())),
                    None => (arg.as_str(), None),
                };
                let pattern = host_part.to_ascii_lowercase();
                validate_referer_pattern(&pattern, placed)?;
                if rules
                    .hosts
                    .iter()
                    .any(|item| referer_patterns_conflict(&item.pattern, &pattern))
                {
                    return Err(placed.invalid(format!(
                        "valid_referers: conflicting parameter \"{host_part}\""
                    )));
                }
                rules
                    .hosts
                    .push(crate::extra::RefererHost { pattern, path });
            }
        }
    }
    Ok(())
}

fn validate_referer_pattern(pattern: &str, placed: &Placed) -> Result<(), ConfigError> {
    if pattern.is_empty() || pattern.contains('\0') || pattern.contains("..") {
        return Err(placed.invalid("valid_referers: хост"));
    }
    let stars = pattern.bytes().filter(|byte| *byte == b'*').count();
    if stars > 1 {
        return Err(placed.invalid("valid_referers: хост"));
    }
    if stars == 1 {
        let leading_dot = pattern.len() > 1 && pattern.starts_with('.');
        let leading_star = pattern.len() > 2 && pattern.starts_with("*.");
        let trailing_star = pattern.len() > 2 && pattern.ends_with(".*");
        if !(leading_dot || leading_star || trailing_star) {
            return Err(placed.invalid("valid_referers: хост"));
        }
    }
    Ok(())
}

fn referer_pattern_side(pattern: &str) -> u8 {
    if pattern.len() > 1 && (pattern.starts_with("*.") || pattern.starts_with('.')) {
        1
    } else if pattern.ends_with(".*") {
        2
    } else {
        0
    }
}

fn referer_head_key(pattern: &str) -> &str {
    pattern
        .strip_prefix("*.")
        .or_else(|| pattern.strip_prefix('.'))
        .unwrap_or(pattern)
}

fn referer_patterns_conflict(one: &str, two: &str) -> bool {
    let one_side = referer_pattern_side(one);
    let two_side = referer_pattern_side(two);
    if one_side == 0 && two_side == 0 {
        return one == two;
    }
    if one_side == 1 && two_side == 1 {
        return referer_head_key(one) == referer_head_key(two);
    }
    if one_side == 2 && two_side == 2 {
        return one.strip_suffix(".*") == two.strip_suffix(".*");
    }
    // Ведущая точка ".example.com" конфликтует с точным example.com (skip=1);
    // "*.example.com" с точным example.com не конфликтует.
    if (one_side == 0 && two_side == 1) || (one_side == 1 && two_side == 0) {
        let (exact, head) = if one_side == 0 {
            (one, two)
        } else {
            (two, one)
        };
        return head.len() > 1 && head.starts_with('.') && &head[1..] == exact;
    }
    false
}

fn validate_referers(rules: &Referers) -> Result<(), ConfigError> {
    if (rules.none || rules.blocked) && !rules.server_names && rules.hosts.is_empty() {
        return Err(ConfigError::Invalid(
            "the \"none\" or \"blocked\" referers are specified in the \"valid_referers\" directive without any valid referer".into(),
        ));
    }
    Ok(())
}

/// При финализации server подставить его имена в `server_names` и проверить
/// требование nginx: none/blocked должны сопровождаться хотя бы одним хостом.
fn seal_referer_server_names(extra: &mut Extra, names: &[String]) -> Result<(), ConfigError> {
    if let Some(rules) = extra.referers.as_mut() {
        if rules.server_names {
            rules.server_names_values = if names.is_empty() {
                vec![String::new()]
            } else {
                names.to_vec()
            };
        }
        validate_referers(rules)?;
    }
    Ok(())
}

fn check_referer_host(host: &str, placed: &Placed) -> Result<(), ConfigError> {
    let ok = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with('-')
        && !host.ends_with('-')
        && !host.starts_with('.')
        && !host.ends_with('.')
        && !host.contains("..")
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-');
    if ok {
        Ok(())
    } else {
        Err(placed.invalid("valid_referers: хост"))
    }
}

fn parse_dav_methods(args: &[String], placed: &Placed) -> Result<DavMethods, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("dav_methods"));
    }
    if args.iter().any(|arg| arg == "off") {
        if args.len() != 1 {
            return Err(placed.invalid("dav_methods"));
        }
        return Ok(DavMethods::default());
    }
    let mut methods = DavMethods::default();
    for arg in args {
        match arg.as_str() {
            "PUT" => methods.put = true,
            "DELETE" => methods.delete = true,
            "MKCOL" => methods.mkcol = true,
            "COPY" => methods.copy = true,
            "MOVE" => methods.relocate = true,
            "PROPFIND" => methods.propfind = true,
            _ => return Err(placed.invalid("dav_methods")),
        }
    }
    Ok(methods)
}

fn parse_userid_mode(args: &[String], placed: &Placed) -> Result<UseridMode, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "on" => Ok(UseridMode::On),
        "off" => Ok(UseridMode::Off),
        "log" => Ok(UseridMode::Log),
        "v1" => Err(placed.invalid("userid: ещё не принимается")),
        _ => Err(placed.invalid("userid: on, off или log")),
    }
}

fn userid_name_token(args: &[String], placed: &Placed, name: &str) -> Result<String, ConfigError> {
    let value = one_string(args, placed)?;
    let ok = (1..=64).contains(&value.len())
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-');
    if ok {
        Ok(value)
    } else {
        Err(placed.invalid(name))
    }
}

fn cookie_path(args: &[String], placed: &Placed) -> Result<String, ConfigError> {
    let value = one_string(args, placed)?;
    let ok = value.starts_with('/')
        && value.len() <= 128
        && value.is_ascii()
        && !value
            .bytes()
            .any(|byte| matches!(byte, b';' | b' ' | b',' | 0));
    if ok {
        Ok(value)
    } else {
        Err(placed.invalid("userid_path"))
    }
}

fn cookie_domain(args: &[String], placed: &Placed) -> Result<Option<String>, ConfigError> {
    let value = one_string(args, placed)?;
    if value == "none" || value == "off" {
        return Ok(None);
    }
    check_referer_host(&value, placed).map_err(|_| placed.invalid("userid_domain"))?;
    Ok(Some(value))
}

fn parse_userid_expires(args: &[String], placed: &Placed) -> Result<UseridExpiry, ConfigError> {
    let text = one_string(args, placed)?;
    match text.as_str() {
        "off" => Ok(UseridExpiry::Off),
        "max" => Ok(UseridExpiry::Max),
        _ => {
            let value =
                parse_time(&text).map_err(|_| placed.invalid(format!("не время ({text})")))?;
            let value = check_duration("userid_expires", value).map_err(|err| placed.wrap(err))?;
            Ok(UseridExpiry::Seconds(value.as_secs()))
        }
    }
}

impl Placed {
    fn wrap(&self, err: ConfigError) -> ConfigError {
        match err {
            ConfigError::Invalid(message) => self.invalid(message),
            other => other,
        }
    }
}

fn collect_var_names(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Dir { name, args, .. } if name == "set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Dir { name, args, .. } if name == "auth_request_set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "map" || name == "split_clients" => {
                if let Some(var) = args.get(1).and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
                collect_var_names(body, out);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "geo" => {
                let raw = if args.len() == 1 {
                    args.first()
                } else {
                    args.get(1)
                };
                if let Some(var) = raw.and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
                collect_var_names(body, out);
            }
            Stmt::Block { body, .. } => collect_var_names(body, out),
            _ => {}
        }
    }
}

/// Имена, которые задаются `set`: в лог-фазе их значения не сохраняются,
/// поэтому `log_format` с ними отвергается, а не печатает пустоту.
fn collect_set_var_names(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Dir { name, args, .. } if name == "set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Block { body, .. } => collect_set_var_names(body, out),
            _ => {}
        }
    }
}

/// Имена, объявляемые `auth_request_set`: в отличие от `set`, их значения
/// сохраняются до log-фазы, поэтому log_format их принимает.
fn collect_auth_set_var_names(stmts: &[Stmt], out: &mut HashSet<String>) {
    for stmt in stmts {
        match stmt {
            Stmt::Dir { name, args, .. } if name == "auth_request_set" => {
                if let Some(var) = args.first().and_then(|raw| vars::def_name(raw)) {
                    out.insert(var);
                }
            }
            Stmt::Block { body, .. } => collect_auth_set_var_names(body, out),
            _ => {}
        }
    }
}

fn claim_var(
    owners: &mut HashMap<String, &'static str>,
    name: &str,
    kind: &'static str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    match owners.get(name).copied() {
        Some("set") if matches!(kind, "set" | "auth_request_set") => Ok(()),
        Some("auth_request_set") if matches!(kind, "set" | "auth_request_set") => Ok(()),
        Some(_) => Err(placed.invalid(format!("переменная {name} повторяется"))),
        None => {
            owners.insert(name.to_string(), kind);
            Ok(())
        }
    }
}

fn reject_var_path(value: &str, placed: &Placed, name: &str) -> Result<(), ConfigError> {
    if value.contains('$') {
        Err(placed.invalid(format!("{name}: ещё не принимается")))
    } else {
        Ok(())
    }
}

fn is_script_directive(name: &str) -> bool {
    matches!(name, "set" | "rewrite" | "break" | "return")
}

fn parse_script_dir(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<Op, ConfigError> {
    match name {
        "set" => parse_set(args, placed, known, owners),
        "rewrite" => parse_rewrite(args, placed, known),
        "break" => {
            if !args.is_empty() {
                return Err(placed.invalid("break"));
            }
            Ok(Op::Break)
        }
        "return" => Ok(Op::Return(parse_return(args, placed, known)?)),
        _ => Err(placed.invalid(format!("{name} ещё не принимается"))),
    }
}

fn parse_set(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<Op, ConfigError> {
    let [name, value] = args else {
        return Err(placed.invalid("set: имя и значение"));
    };
    let Some(name) = vars::def_name(name) else {
        return Err(placed.invalid("set: имя"));
    };
    // nginx не даёт set переопределить неизменяемые встроенные переменные
    // (включая document_root/request_filename и динамические http_/arg_/...).
    if vars::is_builtin(&name) || name.starts_with("upstream_") {
        return Err(placed.invalid(format!("set: встроенная переменная {name} повторяется")));
    }
    claim_var(owners, &name, "set", placed)?;
    let value = vars::parse_template(value, true, known)
        .map_err(|err| placed.invalid(format!("set: {err}")))?;
    Ok(Op::Set { name, value })
}

fn parse_auth_request_set(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<AuthSet, ConfigError> {
    let [raw_name, value] = args else {
        return Err(placed.invalid("auth_request_set: имя и значение"));
    };
    let Some(name) = vars::def_name(raw_name) else {
        return Err(placed.invalid("auth_request_set: имя"));
    };
    // nginx не даёт auth_request_set переопределить неизменяемую встроенную
    // переменную (в том числе динамические http_/arg_/cookie_/sent_http_ и
    // upstream_*): ngx_http_add_variable отвергает duplicate variable.
    if vars::is_builtin(&name) || name.starts_with("upstream_") {
        return Err(placed.invalid(format!(
            "auth_request_set: встроенная переменная {name} повторяется"
        )));
    }
    claim_var(owners, &name, "auth_request_set", placed)?;
    let value = vars::parse_auth_template(value, known)
        .map_err(|err| placed.invalid(format!("auth_request_set: {err}")))?;
    Ok(AuthSet { name, value })
}

fn parse_rewrite(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<Op, ConfigError> {
    let (pattern, replacement, flag) = match args {
        [pattern, replacement] => (pattern, replacement, RewriteFlag::Last),
        [pattern, replacement, flag] => (pattern, replacement, rewrite_flag(flag, placed)?),
        _ => return Err(placed.invalid("rewrite: выражение, замена и флаг")),
    };
    if pattern
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        || replacement
            .bytes()
            .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Err(placed.invalid("rewrite: перевод строки"));
    }
    let pattern = vars::compile_pattern(pattern, false)
        .map_err(|err| placed.invalid(format!("rewrite: {err}")))?;
    // nginx снимает литеральный `?` в конце replacement при разборе
    // конфига: он означает «не дописывать старые аргументы».
    let (replacement, drop_args) = match replacement.strip_suffix('?') {
        Some(stripped) => (stripped, true),
        None => (replacement.as_str(), false),
    };
    if replacement.is_empty() {
        return Err(placed.invalid("rewrite: пустая замена"));
    }
    // nginx сам считает rewrite на абсолютный URL внешним redirect (302),
    // даже если флаг last|break не указан.
    let auto_redirect = replacement.starts_with("http://")
        || replacement.starts_with("https://")
        || replacement.starts_with("$scheme");
    let replacement = vars::parse_template(replacement, true, known)
        .map_err(|err| placed.invalid(format!("rewrite: {err}")))?;
    Ok(Op::Rewrite {
        pattern,
        replacement,
        flag,
        drop_args,
        auto_redirect,
    })
}

fn rewrite_flag(text: &str, placed: &Placed) -> Result<RewriteFlag, ConfigError> {
    match text {
        "last" => Ok(RewriteFlag::Last),
        "break" => Ok(RewriteFlag::Break),
        "redirect" => Ok(RewriteFlag::Redirect),
        "permanent" => Ok(RewriteFlag::Permanent),
        _ => Err(placed.invalid("rewrite: флаг")),
    }
}

fn parse_if(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<Op, ConfigError> {
    let cond = parse_cond(args, placed, known)?;
    let mut ops = Vec::new();
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if is_script_directive(name) => {
                ops.push(parse_script_dir(name, args, &placed, known, owners)?);
            }
            // nginx допускает внутри if только директивы rewrite-модуля:
            // set, rewrite, return, break. Вложенный if, add_header, root,
            // proxy_pass и т.п. — явная ошибка конфигурации.
            _ => {
                let name = match stmt {
                    Stmt::Dir { name, .. } | Stmt::Block { name, .. } => name.as_str(),
                };
                return Err(placed.invalid(format!(
                    "if: директива {name} ещё не принимается (разрешены set, rewrite, return, break)"
                )));
            }
        }
    }
    Ok(Op::If { cond, body: ops })
}

/// Снять внешние скобки `if (...)`. Токенайзер конфига не отделяет `(`/`)`
/// от слов, поэтому скобки могут быть как отдельными аргументами, так и
/// приклеены к первому/последнему операнду. Снимаем ровно одну пару.
fn cond_parts(args: &[String], placed: &Placed) -> Result<Vec<String>, ConfigError> {
    let mut parts = args.to_vec();
    let Some(first) = parts.first().cloned() else {
        return Err(placed.invalid("if: пустое условие"));
    };
    let Some(rest) = first.strip_prefix('(') else {
        return Err(placed.invalid("if: условие должно быть в скобках"));
    };
    if rest.is_empty() {
        parts.remove(0);
    } else {
        parts[0] = rest.to_string();
    }
    let Some(last) = parts.last_mut() else {
        return Err(placed.invalid("if: пустое условие"));
    };
    if last == ")" {
        parts.pop();
    } else if let Some(stripped) = last.strip_suffix(')') {
        let stripped = stripped.to_string();
        *last = stripped;
    } else {
        return Err(placed.invalid("if: не закрыта скобка условия"));
    }
    if parts.is_empty() {
        return Err(placed.invalid("if: пустое условие"));
    }
    Ok(parts)
}

fn cond_variable(
    raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<String, ConfigError> {
    let Some(name) = raw.strip_prefix('$') else {
        return Err(placed.invalid("if: слева должна быть переменная $name"));
    };
    if name.is_empty()
        || !name
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || ch == '_')
        || !vars::var_known(name, known)
    {
        return Err(placed.invalid("if: эта переменная ещё не принимается"));
    }
    Ok(name.to_string())
}

fn cond_file_operator(text: &str) -> Option<(vars::FileTest, bool)> {
    let (negate, op) = match text.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let op = match op {
        "-f" => vars::FileTest::File,
        "-d" => vars::FileTest::Dir,
        "-e" => vars::FileTest::Exists,
        "-x" => vars::FileTest::Exec,
        _ => return None,
    };
    Some((op, negate))
}

fn parse_cond(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<Cond, ConfigError> {
    let parts = cond_parts(args, placed)?;
    match parts.as_slice() {
        [one] => Ok(Cond::Truthy {
            name: cond_variable(one, placed, known)?,
        }),
        [op, operand] if cond_file_operator(op).is_some() => {
            let (op, negate) = cond_file_operator(op).expect("оператор проверен");
            let path = vars::parse_template(operand, true, known)
                .map_err(|err| placed.invalid(format!("if: {err}")))?;
            Ok(Cond::File { op, path, negate })
        }
        [op, _] if op.starts_with('-') || op.starts_with("!-") => {
            Err(placed.invalid(format!("if: неизвестный файловый оператор {op}")))
        }
        [left, op, right] => {
            let name = cond_variable(left, placed, known)?;
            match op.as_str() {
                "=" | "!=" => {
                    let value = vars::parse_template(right, true, known)
                        .map_err(|err| placed.invalid(format!("if: {err}")))?;
                    if op == "=" {
                        Ok(Cond::Eq { name, value })
                    } else {
                        Ok(Cond::Ne { name, value })
                    }
                }
                "~" | "~*" | "!~" | "!~*" => Ok(Cond::Re {
                    name,
                    pattern: vars::compile_pattern(right, op.ends_with('*'))
                        .map_err(|err| placed.invalid(format!("if: {err}")))?,
                    negate: op.starts_with('!'),
                }),
                _ => Err(placed.invalid(format!("if: неизвестный оператор {op}"))),
            }
        }
        _ => {
            Err(placed.invalid("if: условие должно быть $var, $var op value или -f/-d/-e/-x path"))
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VarScope {
    Http,
    Stream,
}

impl VarScope {
    fn parse_template(
        self,
        raw: &str,
        allow_captures: bool,
        known: &HashSet<String>,
    ) -> Result<vars::Template, String> {
        match self {
            Self::Http => vars::parse_template(raw, allow_captures, known),
            Self::Stream => vars::parse_stream_template(raw, allow_captures, known),
        }
    }

    fn known(self, name: &str, known: &HashSet<String>) -> bool {
        match self {
            Self::Http => vars::var_known(name, known),
            Self::Stream => vars::stream_var_known(name, known),
        }
    }
}

fn parse_map(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<Map, ConfigError> {
    let [source, dest] = args else {
        return Err(placed.invalid("map: источник и переменная"));
    };
    let source = source_var(source, placed, known, scope)?;
    let dest = dest_var(dest, placed)?;
    let mut default = vars::Template::literal("");
    let mut saw_default = false;
    let mut exact: Vec<(String, vars::Template)> = Vec::new();
    let mut prefix_masks: Vec<MapPrefixMask> = Vec::new();
    let mut suffix_masks: Vec<(String, vars::Template)> = Vec::new();
    let mut regexes = Vec::new();
    let mut hostnames = false;
    let mut volatile = false;
    for stmt in body {
        let placed = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(placed.invalid("map: неожиданный блок"));
        };
        // nginx различает специальные параметры по числу аргументов:
        // `hostnames`/`volatile` — ровно один токен, `default` — ровно два.
        // `hostnames x`/`volatile x` — обычные ключи, `hostnames` после
        // значений влияет только на последующие записи (как в nginx).
        if args.is_empty() && name == "hostnames" {
            hostnames = true;
            continue;
        }
        if args.is_empty() && name == "volatile" {
            volatile = true;
            continue;
        }
        if name == "default" && args.len() == 1 {
            if saw_default {
                return Err(placed.invalid("default повторяется"));
            }
            saw_default = true;
            default = map_value(args, &placed, known, scope)?;
            continue;
        }
        push_map_key(
            name,
            args,
            &placed,
            known,
            hostnames,
            scope,
            &mut exact,
            &mut prefix_masks,
            &mut suffix_masks,
            &mut regexes,
        )?;
    }
    Ok(Map {
        source,
        dest,
        default,
        exact,
        prefix_masks,
        suffix_masks,
        regexes,
        hostnames,
        volatile,
    })
}

#[allow(clippy::too_many_arguments)]
fn push_map_key(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    hostnames: bool,
    scope: VarScope,
    exact: &mut Vec<(String, vars::Template)>,
    prefix_masks: &mut Vec<MapPrefixMask>,
    suffix_masks: &mut Vec<(String, vars::Template)>,
    regexes: &mut Vec<MapRegex>,
) -> Result<(), ConfigError> {
    let (pattern, ignore_case, value_args) = if let Some(pattern) = name.strip_prefix("~*") {
        if pattern.is_empty() {
            let [pattern, value] = args else {
                return Err(placed.invalid("map: значение"));
            };
            (pattern.as_str(), true, std::slice::from_ref(value))
        } else {
            (pattern, true, args)
        }
    } else if let Some(pattern) = name.strip_prefix('~') {
        if pattern.is_empty() {
            let [pattern, value] = args else {
                return Err(placed.invalid("map: значение"));
            };
            (pattern.as_str(), false, std::slice::from_ref(value))
        } else {
            (pattern, false, args)
        }
    } else {
        ("", false, args)
    };
    if !pattern.is_empty() {
        if value_args.len() != 1 {
            return Err(placed.invalid("map: значение"));
        }
        let value = scope
            .parse_template(&value_args[0], true, known)
            .map_err(|err| placed.invalid(format!("map: {err}")))?;
        let pattern = vars::compile_pattern(pattern, ignore_case)
            .map_err(|err| placed.invalid(format!("map: {err}")))?;
        regexes.push(MapRegex { pattern, value });
        return Ok(());
    }
    // nginx снимает один ведущий `\` с точного ключа (например `\default`
    // или `\hostnames`) уже после распознавания специальных параметров.
    let raw_key = name.strip_prefix('\\').unwrap_or(name);
    let key = raw_key.to_ascii_lowercase();
    let conflict = || placed.invalid(format!("map: конфликтующий параметр {raw_key}"));
    let invalid = || placed.invalid(format!("map: недопустимый hostname или маска {raw_key}"));
    if !hostnames {
        // Без `hostnames` `*` — обычный символ точного ключа; сравнение
        // строк и так идёт без учёта регистра.
        if exact.iter().any(|(exists, _)| exists == &key)
            || prefix_masks
                .iter()
                .any(|mask| mask.apex && mask.domain == key)
        {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        exact.push((key, value));
        return Ok(());
    }
    if key.is_empty() || key.contains('\0') || key.contains("..") {
        return Err(invalid());
    }
    let wildcards = key.matches('*').count();
    if wildcards > 1 {
        return Err(invalid());
    }
    if let Some(domain) = key.strip_prefix("*.") {
        if domain.is_empty() || domain.contains('*') {
            return Err(invalid());
        }
        if prefix_masks.iter().any(|mask| mask.domain == domain) {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        prefix_masks.push(MapPrefixMask {
            domain: domain.to_string(),
            apex: false,
            value,
        });
        return Ok(());
    }
    if key.len() > 1 && key.starts_with('.') {
        let domain = &key[1..];
        if domain.is_empty() || domain.contains('*') {
            return Err(invalid());
        }
        // `.example.com` в nginx — сокращение для `example.com` +
        // `*.example.com`, поэтому конфликтует и с точным apex-ключом.
        if exact.iter().any(|(exists, _)| exists == domain)
            || prefix_masks.iter().any(|mask| mask.domain == domain)
        {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        prefix_masks.push(MapPrefixMask {
            domain: domain.to_string(),
            apex: true,
            value,
        });
        return Ok(());
    }
    if let Some(domain) = key.strip_suffix(".*") {
        if domain.is_empty() || domain.contains('*') {
            return Err(invalid());
        }
        if suffix_masks.iter().any(|(exists, _)| exists == domain) {
            return Err(conflict());
        }
        let value = map_value(args, placed, known, scope)?;
        suffix_masks.push((domain.to_string(), value));
        return Ok(());
    }
    if wildcards != 0 {
        return Err(invalid());
    }
    if exact.iter().any(|(exists, _)| exists == &key)
        || prefix_masks
            .iter()
            .any(|mask| mask.apex && mask.domain == key)
    {
        return Err(conflict());
    }
    let value = map_value(args, placed, known, scope)?;
    exact.push((key, value));
    Ok(())
}

fn map_value(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<vars::Template, ConfigError> {
    let [value] = args else {
        return Err(placed.invalid("map: значение"));
    };
    scope
        .parse_template(value, true, known)
        .map_err(|err| placed.invalid(format!("map: {err}")))
}

fn parse_geo(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<Geo, ConfigError> {
    let (source, dest) = match args {
        [dest] => ("$remote_addr".to_string(), dest.as_str()),
        [source, dest] => (source.clone(), dest.as_str()),
        _ => return Err(placed.invalid("geo: переменная")),
    };
    let source = source_var(&source, placed, known, scope)?;
    let dest = dest_var(dest, placed)?;
    let mut default = vars::Template::literal("");
    let mut rules: Vec<(crate::access::Net, vars::Template)> = Vec::new();
    let mut ranges: Vec<GeoRange> = Vec::new();
    let mut ranges_mode = false;
    // В nginx `ranges` обязан идти до первой записи CIDR/default режима:
    // те создают radix tree, после чего `ranges` уже не переключить.
    let mut cidr_seen = false;
    let mut volatile = false;
    for stmt in body {
        let placed = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(placed.invalid("geo: неожиданный блок"));
        };
        if args.is_empty() && name == "ranges" {
            if !ranges_mode && cidr_seen {
                return Err(placed.invalid("geo: ranges должен быть первой директивой в блоке"));
            }
            ranges_mode = true;
            continue;
        }
        if args.is_empty() && name == "volatile" {
            volatile = true;
            continue;
        }
        if name == "proxy_recursive" {
            return Err(placed.invalid("geo: proxy_recursive ещё не принимается"));
        }
        if name == "proxy" {
            return Err(placed.invalid("geo: proxy ещё не принимается"));
        }
        if name == "delete" {
            return Err(placed.invalid("geo: delete ещё не принимается"));
        }
        if name == "include" {
            // Парсер раскрывает include до вызова parse_geo; ветка остаётся
            // защитой на случай ручной сборки Stmt.
            return Err(placed.invalid("geo: include не раскрыт"));
        }
        if name == "default" && args.len() == 1 {
            let value = plain_value(args, &placed, known, "geo", scope)?;
            default = value;
            if !ranges_mode {
                cidr_seen = true;
                // В CIDR-режиме `default` вставляет /0 в оба дерева. Более
                // поздний default перекрывает ранее заданные /0, как и в
                // nginx (повторное вставление заменяет значение).
                rules.retain(|(net, _)| match net {
                    crate::access::Net::V4 { prefix, .. } => *prefix != 0,
                    crate::access::Net::V6 { prefix, .. } => *prefix != 0,
                });
            }
            continue;
        }
        if ranges_mode {
            let (start, end) =
                parse_geo_range(name).map_err(|_| placed.invalid("geo: диапазон"))?;
            let value = plain_value(args, &placed, known, "geo", scope)?;
            add_geo_range(&mut ranges, start, end, value).map_err(|_| {
                placed.invalid("geo: диапазон пересекается с уже заданным диапазоном")
            })?;
        } else {
            let net = parse_geo_net(name).map_err(|_| placed.invalid("geo: адрес"))?;
            let value = plain_value(args, &placed, known, "geo", scope)?;
            cidr_seen = true;
            rules.push((net, value));
        }
    }
    Ok(Geo {
        source,
        dest,
        default,
        rules,
        ranges,
        ranges_mode,
        volatile,
    })
}

fn parse_geo_net(text: &str) -> Result<crate::access::Net, ()> {
    if text.contains('-') {
        return Err(());
    }
    if let Some((ip, prefix)) = text.split_once('/') {
        let prefix: u8 = prefix.parse().map_err(|_| ())?;
        let ip: IpAddr = ip.parse().map_err(|_| ())?;
        return match ip {
            IpAddr::V4(addr) if prefix <= 32 => Ok(crate::access::Net::V4 { addr, prefix }),
            IpAddr::V6(addr) if prefix <= 128 => Ok(crate::access::Net::V6 { addr, prefix }),
            _ => Err(()),
        };
    }
    let ip: IpAddr = text.parse().map_err(|_| ())?;
    match ip {
        IpAddr::V4(addr) => Ok(crate::access::Net::V4 { addr, prefix: 32 }),
        IpAddr::V6(addr) => Ok(crate::access::Net::V6 { addr, prefix: 128 }),
    }
}

fn parse_geo_range(text: &str) -> Result<(Ipv4Addr, Ipv4Addr), ()> {
    let (start, end) = text.split_once('-').ok_or(())?;
    let start: Ipv4Addr = start.parse().map_err(|_| ())?;
    let end: Ipv4Addr = end.parse().map_err(|_| ())?;
    if u32::from(start) > u32::from(end) {
        return Err(());
    }
    Ok((start, end))
}

/// Добавить диапазон с семантикой `ngx_http_geo_add_range`: новый диапазон
/// либо не пересекается с существующими, либо целиком лежит в одном из них.
/// В последнем случае он вытесняет старое значение только внутри себя
/// (старый диапазон делится на левую/правую части). Идентичный диапазон
/// заменяет значение (последний выигрывает). Частичное пересечение и
/// диапазон, накрывающий существующий, — ошибка.
fn add_geo_range(
    ranges: &mut Vec<GeoRange>,
    start: Ipv4Addr,
    end: Ipv4Addr,
    value: vars::Template,
) -> Result<(), ()> {
    let s = u32::from(start);
    let e = u32::from(end);
    let mut overlaps = ranges
        .iter()
        .enumerate()
        .filter(|(_, range)| u32::from(range.end) >= s && u32::from(range.start) <= e)
        .map(|(index, _)| index);
    let Some(first) = overlaps.next() else {
        let at = ranges.partition_point(|range| u32::from(range.start) < s);
        ranges.insert(at, GeoRange { start, end, value });
        return Ok(());
    };
    if overlaps.next().is_some() {
        return Err(());
    }
    let range = &ranges[first];
    let old_start = u32::from(range.start);
    let old_end = u32::from(range.end);
    if old_start > s || e > old_end {
        return Err(());
    }
    let old_value = range.value.clone();
    ranges.remove(first);
    let mut replacement = Vec::with_capacity(3);
    if old_start < s {
        replacement.push(GeoRange {
            start: Ipv4Addr::from(old_start),
            end: Ipv4Addr::from(s - 1),
            value: old_value.clone(),
        });
    }
    replacement.push(GeoRange { start, end, value });
    if e < old_end {
        replacement.push(GeoRange {
            start: Ipv4Addr::from(e + 1),
            end: Ipv4Addr::from(old_end),
            value: old_value,
        });
    }
    ranges.splice(first..first, replacement);
    Ok(())
}

fn parse_split(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<Split, ConfigError> {
    let [key, dest] = args else {
        return Err(placed.invalid("split_clients: строка и переменная"));
    };
    if key.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(placed.invalid("split_clients: перевод строки"));
    }
    let key = scope
        .parse_template(key, false, known)
        .map_err(|err| placed.invalid(format!("split_clients: {err}")))?;
    let dest = dest_var(dest, placed)?;
    let mut arms = Vec::new();
    let mut sum = 0u32;
    let mut starred = false;
    for stmt in body {
        let placed = place_of(stmt);
        let Stmt::Dir { name, args, .. } = stmt else {
            return Err(placed.invalid("split_clients ещё не принимается"));
        };
        if starred {
            return Err(placed.invalid("split_clients: *"));
        }
        let value = plain_value(args, &placed, known, "split_clients", scope)?;
        if name == "*" {
            starred = true;
            arms.push(SplitArm { share: None, value });
            continue;
        }
        let share =
            vars::parse_share(name).map_err(|_| placed.invalid("split_clients: процент"))?;
        sum = sum.saturating_add(share);
        if sum > 10_000 {
            return Err(placed.invalid("split_clients: процент"));
        }
        arms.push(SplitArm {
            share: Some(share),
            value,
        });
    }
    if !starred && sum != 10_000 {
        return Err(placed.invalid("split_clients: процент"));
    }
    if arms.is_empty() {
        return Err(placed.invalid("split_clients пуст"));
    }
    Ok(Split { key, dest, arms })
}

fn plain_value(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    what: &str,
    scope: VarScope,
) -> Result<vars::Template, ConfigError> {
    let [value] = args else {
        return Err(placed.invalid(format!("{what}: значение")));
    };
    scope
        .parse_template(value, false, known)
        .map_err(|err| placed.invalid(format!("{what}: {err}")))
}

fn source_var(
    raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
    scope: VarScope,
) -> Result<String, ConfigError> {
    let Some(name) = raw.strip_prefix('$') else {
        return Err(placed.invalid("источник: ещё не принимается"));
    };
    if !scope.known(name, known) || name.is_empty() {
        return Err(placed.invalid(format!("${name}: ещё не принимается")));
    }
    Ok(name.to_string())
}

fn dest_var(raw: &str, placed: &Placed) -> Result<String, ConfigError> {
    vars::def_name(raw).ok_or_else(|| placed.invalid("переменная"))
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
        let broken = text_config("http { server { if ($hostname) { return 200; } } }").unwrap_err();
        assert!(
            broken.to_string().contains("ещё не принимается"),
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
            proxied.to_string().contains("ещё не принимается"),
            "{proxied}"
        );
        let variable = text_config(
            "http { server { listen 127.0.0.1:9; root t; add_header X-A $hostname; } }",
        )
        .unwrap_err();
        assert!(
            variable.to_string().contains("ещё не принимается"),
            "{variable}"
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
        assert!(unix.to_string().contains("ещё не принимается"), "{unix}");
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
                "http { server { listen 127.0.0.1:9; return 200 $hostname; } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; root $uri; } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_certificate $host; ssl_certificate_key k; } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; if ($hostname = x) { return 200 x; } } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; location / { if ($uri = /) { root /elsewhere; } } } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; location / { if ($uri = /) { proxy_pass http://127.0.0.1:9; } } } }",
                "ещё не принимается",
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
        assert!(dots.contains("400"), "{dots}");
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
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_push_preload on; } }",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9; root t; http2_max_concurrent_pushes 8; } }",
                "ещё не принимается",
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
                "ещё не принимается",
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
            assert!(
                err.to_string().contains("ещё не принимается"),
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
    const COMPAT_HINT_CASES: [(&str, &str, bool, bool); 9] = [
        ("sendfile", "sendfile on;", true, true),
        ("sendfile_max_chunk", "sendfile_max_chunk 1m;", true, true),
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
                "sendfile",
                "sendfile_max_chunk",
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
        assert!(hint_in("http", "sendfile off;").is_ok());
        assert!(hint_in("http", "tcp_nopush off;").is_ok());
        assert!(hint_in("http", "tcp_nodelay on;").is_ok());
    }

    #[test]
    fn compat_hints_warn_once_per_name_without_changing_behavior() {
        let config = text_config(
            r#"
            events {}
            http {
                sendfile on;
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
                    sendfile off;
                    sendfile_max_chunk 1m;
                    tcp_nopush off;
                    location / {
                        sendfile on;
                        tcp_nopush off;
                        sendfile_max_chunk 2m;
                    }
                }
            }
            "#,
        )
        .unwrap();
        assert_eq!(config.warnings.len(), 9, "{:?}", config.warnings);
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
            ("http", "sendfile 1;", "sendfile"),
            ("http", "sendfile;", "sendfile"),
            ("http", "sendfile on off;", "sendfile"),
            ("server", "tcp_nopush maybe;", "tcp_nopush"),
            ("location", "tcp_nodelay 0;", "tcp_nodelay"),
            ("http", "sendfile_max_chunk;", "sendfile_max_chunk"),
            ("http", "sendfile_max_chunk off;", "sendfile_max_chunk"),
            ("http", "sendfile_max_chunk 1x;", "sendfile_max_chunk"),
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
        assert_eq!(config.warnings.len(), 9, "{:?}", config.warnings);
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
        assert_eq!(
            buffers.temp_path,
            crate::proxy::ProxyBuffers::default().temp_path
        );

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
            body.temp_path,
            std::env::temp_dir().join("nginr-client-temp")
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
            ("ssl_dhparam dh.pem;", "ssl_dhparam не поддерживается"),
            ("ssl_verify_depth 1;", "ssl_verify_depth не поддерживается"),
            ("ssl_session_ticket_key ticket.key;", "ssl_session_ticket_key не поддерживается"),
            ("ssl_conf_command Options;", "ssl_conf_command не поддерживается"),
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
        // memcached_buffering stays unsupported.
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
        assert!(config_with_location(
            "location /a { memcached_pass 127.0.0.1:9; memcached_buffering off; }"
        )
        .is_err());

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
            ("if ($hostname) { return 200; }", "ещё не принимается"),
            (
                "if ($uri) { add_header X-A 1; }",
                "директива add_header ещё не принимается",
            ),
            (
                "if ($uri) { root /elsewhere; }",
                "директива root ещё не принимается",
            ),
            (
                "if ($uri) { proxy_pass http://127.0.0.1:9; }",
                "директива proxy_pass ещё не принимается",
            ),
            (
                "if ($uri) { if ($arg_a) { return 200; } }",
                "директива if ещё не принимается",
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
                    error.contains("ещё не принимается"),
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
        assert!(error.contains("ещё не принимается"), "{error}");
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
            assert!(error.contains("ещё не принимается"), "{directive}: {error}");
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
            include_str!("../tests/php_fpm/conf/debian-12/snippets/fastcgi-php.conf"),
        )
        .unwrap();
        std::fs::write(
            conf.join("fastcgi.conf"),
            include_str!("../tests/php_fpm/conf/debian-12/fastcgi.conf"),
        )
        .unwrap();
        std::fs::write(
            conf.join("stock").join("fastcgi_params"),
            include_str!("../tests/php_fpm/conf/nginx-stable/fastcgi_params"),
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
            "proxy 127.0.0.1;",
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
}
