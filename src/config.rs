use std::collections::BTreeMap;
use std::io::Write as _;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Deserialize;

#[path = "nginx_conf.rs"]
mod nginx_conf;

const MAX_CONNECTIONS: u32 = 1_048_576;
const MIN_HEADER_BYTES: u64 = 1024;
const MAX_HEADER_BYTES: u64 = 1024 * 1024;
const MAX_BODY_BYTES: u64 = 1024 * 1024 * 1024;
const MIN_TIMEOUT_SECS: u64 = 1;
const MAX_TIMEOUT_SECS: u64 = 600;

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    pub max_connections: u32,
    pub max_header_bytes: u64,
    pub max_body_bytes: u64,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub sites: Vec<Site>,
    pub tls: Option<TlsSetup>,
    pub others: Vec<Endpoint>,
    pub challenges: crate::acme::ChallengeBoard,
    pub acme: Vec<crate::acme::Job>,
    pub zones: Arc<crate::access::Zones>,
    pub http_vars: Arc<crate::vars::HttpVars>,
    pub http2: Http2,
    pub http3: Http3,
    pub serve_http: bool,
    pub stream: crate::stream::Runtime,
    pub mail: crate::mail::Runtime,
    /// Предупреждения времени загрузки конфига: принятые compatibility-hint
    /// директивы (`sendfile`, `tcp_nopush`, ...) и явные небезопасные
    /// настройки (`proxy_ssl_verify off`). main печатает их с target `compat`.
    pub warnings: Vec<String>,
    /// Глобальный (main/http) nginx-совместимый error_log. `None` — отдельного
    /// файла/ stderr-потока нет; tracing в stdout продолжает работать.
    pub error_log: Option<ErrorLog>,
}

/// Уровень nginx error_log. `Debug` — самый подробный, `Emerg` — самый важный.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Notice,
    Warn,
    Error,
    Crit,
    Alert,
    Emerg,
}

impl LogLevel {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "debug" => Self::Debug,
            "info" => Self::Info,
            "notice" => Self::Notice,
            "warn" | "warning" => Self::Warn,
            "error" => Self::Error,
            "crit" => Self::Crit,
            "alert" => Self::Alert,
            "emerg" => Self::Emerg,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Crit => "crit",
            Self::Alert => "alert",
            Self::Emerg => "emerg",
        }
    }
}

/// Общий append-обработчик файла журнала: один `File` на путь, запись под
/// `Mutex` целой строкой. Файл открывается в режиме добавления при разборе
/// конфига; каталоги не создаются.
pub struct LogFile {
    path: PathBuf,
    file: Mutex<std::fs::File>,
}

impl std::fmt::Debug for LogFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LogFile")
            .field("path", &self.path)
            .finish()
    }
}

impl LogFile {
    pub fn open(path: &Path) -> std::io::Result<Arc<Self>> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            file: Mutex::new(file),
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Дописать строку с `\n`. Ошибка записи не роняет сервер: сообщение
    /// уходит в stderr (tracing-приёмник не задействуется, чтобы не зациклиться).
    pub fn write_line(&self, line: &str) {
        let mut data = Vec::with_capacity(line.len() + 1);
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        let result = {
            let mut file = self
                .file
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            file.write_all(&data)
        };
        if let Err(err) = result {
            eprintln!("запись в {} не удалась: {err}", self.path.display());
        }
    }
}

#[derive(Debug, Clone)]
pub enum ErrorLogTarget {
    Off,
    Stderr,
    File(Arc<LogFile>),
}

/// nginx-совместимый error_log: цель, минимальный уровень и формат строки.
#[derive(Debug, Clone)]
pub struct ErrorLog {
    pub target: ErrorLogTarget,
    pub level: LogLevel,
}

impl ErrorLog {
    pub fn off() -> Self {
        Self {
            target: ErrorLogTarget::Off,
            level: LogLevel::Error,
        }
    }

    /// Записать сообщение, если его уровень не ниже настроенного порога.
    pub fn write(&self, level: LogLevel, message: &str) {
        if level < self.level {
            return;
        }
        let line = format!(
            "{} [{}] {}#0: {}",
            error_timestamp(),
            level.as_str(),
            std::process::id(),
            message
        );
        match &self.target {
            ErrorLogTarget::Off => {}
            ErrorLogTarget::Stderr => eprintln!("{line}"),
            ErrorLogTarget::File(file) => file.write_line(&line),
        }
    }
}

fn error_timestamp() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Встроенный формат `combined` (nginx).
pub const COMBINED_LOG_FORMAT: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

/// Описание пользовательского `log_format` (или встроенного `combined`).
#[derive(Debug, Clone)]
pub struct LogFormat {
    pub name: String,
    pub template: crate::vars::Template,
    pub escape: crate::vars::LogEscape,
}

/// Куда и в каком формате пишется строка access-лога.
#[derive(Debug, Clone)]
pub struct AccessLogSink {
    pub path: PathBuf,
    pub format: Arc<LogFormat>,
    pub file: Arc<LogFile>,
}

impl AccessLogSink {
    /// Отрисовать и записать одну строку по итоговому снимку запроса.
    pub fn write(&self, log: &crate::vars::LogSnapshot, access: &crate::vars::AccessValues) {
        let mut req =
            crate::vars::Req::from_parts(log.parts.clone(), log.headers.clone(), &log.http_vars);
        req.set_access(access.clone());
        req.set_secure(log.secure.clone());
        req.set_fastcgi(log.fastcgi.clone());
        req.bind("upstream_cache_status", log.upstream_cache_status.clone());
        for (name, value) in &log.auth_vars {
            req.bind(name, value.clone());
        }
        let Ok(line) = req.expand_log(&self.format.template, self.format.escape) else {
            return;
        };
        self.file.write_line(&line);
    }
}

tokio::task_local! {
    /// error_log, выбранный для текущего HTTP-запроса (location/server/http).
    static REQUEST_ERROR_LOG: Option<ErrorLog>;
}

/// Выполнить future с выбранным error_log для tracing-событий этой задачи.
pub(crate) async fn with_request_error_log<F: std::future::Future>(
    sink: Option<ErrorLog>,
    future: F,
) -> F::Output {
    REQUEST_ERROR_LOG.scope(sink, future).await
}

fn current_error_log() -> Option<ErrorLog> {
    REQUEST_ERROR_LOG
        .try_with(|sink| sink.clone())
        .ok()
        .flatten()
}

/// Слой tracing, дублирующий события в настроенный error_log (nginx-формат).
/// События с target `access` исключены: это отдельный access-лоток, не nginx
/// error_log. Если для задачи запроса выбран error_log, используется он, иначе
/// глобальный (main/http).
pub struct ErrorLogLayer {
    fallback: Option<ErrorLog>,
    /// Самый подробный порог среди всех error_log конфига. Нужен для
    /// `enabled`: без него слой включил бы все trace-события процесса.
    active: Option<LogLevel>,
}

#[derive(Default)]
struct EventFields {
    message: String,
    extra: Vec<String>,
}

impl tracing::field::Visit for EventFields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.extra.push(format!("{}={value}", field.name()));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.extra.push(format!("{}={value:?}", field.name()));
        }
    }
}

fn tracing_level(level: &tracing::Level) -> LogLevel {
    match *level {
        tracing::Level::TRACE | tracing::Level::DEBUG => LogLevel::Debug,
        tracing::Level::INFO => LogLevel::Info,
        tracing::Level::WARN => LogLevel::Warn,
        tracing::Level::ERROR => LogLevel::Error,
    }
}

impl<S> tracing_subscriber::Layer<S> for ErrorLogLayer
where
    S: tracing::Subscriber,
{
    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if metadata.target() == "access" {
            return false;
        }
        let Some(threshold) = self.active else {
            return false;
        };
        tracing_level(metadata.level()) >= threshold
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() == "access" {
            return;
        }
        let Some(sink) = current_error_log().or_else(|| self.fallback.clone()) else {
            return;
        };
        let level = tracing_level(event.metadata().level());
        if level < sink.level {
            return;
        }
        let mut fields = EventFields::default();
        event.record(&mut fields);
        let message = if fields.extra.is_empty() {
            fields.message
        } else if fields.message.is_empty() {
            fields.extra.join(" ")
        } else {
            format!("{} {}", fields.message, fields.extra.join(" "))
        };
        sink.write(level, &message);
    }
}

impl Config {
    /// Слой tracing для mirror-записи в nginx-style error_log. Возвращается
    /// непрозрачный тип, чтобы main мог подключить слой без доступа к
    /// внутренним модулям крейта.
    pub fn error_log_layer(
        &self,
    ) -> impl tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync + 'static {
        let mut active: Option<LogLevel> = None;
        let mut consider = |sink: &Option<ErrorLog>| {
            if let Some(log) = sink {
                if !matches!(log.target, ErrorLogTarget::Off) {
                    active = Some(active.map_or(log.level, |current| current.min(log.level)));
                }
            }
        };
        consider(&self.error_log);
        for site in self.sites.iter().chain(
            self.others
                .iter()
                .flat_map(|endpoint| endpoint.sites.iter()),
        ) {
            consider(&site.reply.error_log);
            for location in &site.locations {
                consider(&location.reply.error_log);
            }
        }
        ErrorLogLayer {
            fallback: self.error_log.clone(),
            active,
        }
    }
}

pub use crate::tls::TlsSetup;

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub listen: SocketAddr,
    pub sites: Vec<Site>,
    pub tls: Option<TlsSetup>,
    pub http2: Http2,
    pub http3: Http3,
}

/// Параметры HTTP/3 одного слушающего сокета.
/// `on` включает UDP только вместе с `listen quic` и `ssl`.
/// В этом сервере по умолчанию выключено: без явного `http3 on` сокет не открывается.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http3 {
    pub on: bool,
    pub max_concurrent_streams: u32,
    pub handshake_timeout: Duration,
}

impl Default for Http3 {
    fn default() -> Self {
        Self {
            on: false,
            max_concurrent_streams: 128,
            handshake_timeout: Duration::from_secs(10),
        }
    }
}

/// Параметры HTTP/2 одного слушающего сокета. `on` по умолчанию выключен.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Http2 {
    pub on: bool,
    pub max_concurrent_streams: u32,
    pub max_header_size: u32,
    pub max_field_size: usize,
    pub max_requests: u32,
    pub chunk_size: usize,
    pub idle_timeout: Duration,
    pub recv_timeout: Duration,
}

impl Default for Http2 {
    fn default() -> Self {
        Self {
            on: false,
            max_concurrent_streams: 128,
            max_header_size: 16 * 1024,
            max_field_size: 4 * 1024,
            max_requests: 1000,
            chunk_size: 8 * 1024,
            idle_timeout: Duration::from_secs(180),
            recv_timeout: Duration::from_secs(30),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Site {
    pub names: Vec<String>,
    pub default: bool,
    pub locations: Vec<Location>,
    pub redirect: Option<crate::vars::ReturnTo>,
    pub reply: Reply,
    pub access: crate::access::Access,
    pub script: Vec<crate::vars::Op>,
    pub rewrite_log: bool,
}

pub use crate::vars::ReturnTo;

#[derive(Debug, Clone)]
pub struct Location {
    pub kind: LocationKind,
    pub files: Option<Files>,
    pub proxy: Option<crate::proxy::Proxy>,
    pub grpc: Option<crate::grpc::Grpc>,
    pub app: Option<crate::apps::App>,
    pub reply: Reply,
    pub access: crate::access::Access,
    pub script: Vec<crate::vars::Op>,
    pub rewrite_log: bool,
    pub extra: crate::extra::Extra,
}

/// Встроенный Content-Type для файлов, расширение которых не найдено в
/// таблице `types` и для которых не задан `default_type`.
pub const FALLBACK_CONTENT_TYPE: &str = "application/octet-stream";

/// MIME-таблица статических файлов из встроенной таблицы и директив
/// `types { ... }` по пути http → server → location.
///
/// Наследование: если на уровне нет своего `types`, контекст получает таблицу
/// родителя (корень — встроенную). Каждый блок `types` текущего уровня
/// добавляет свои расширения к уже унаследованным и переопределяет совпавшие;
/// несколько блоков на одном уровне накапливаются, побеждает последняя запись.
/// Явный пустой `types {}` таблицу не очищает. Это отличается от nginx, где
/// локальный `types` заменяет унаследованную таблицу целиком: здесь встроенные
/// типы (html/css/js/json и т. д.) продолжают работать и при заданном `types`.
/// `default_type` наследуется как обычное значение; `None` — встроенный
/// fallback [`FALLBACK_CONTENT_TYPE`] (а не nginx-овский `text/plain`), чтобы
/// не менять поведение конфигов без `default_type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentTypes {
    /// Расширение в нижнем регистре без точки → значение Content-Type.
    pub map: Arc<BTreeMap<String, String>>,
    /// Явный `default_type`; `None` — встроенный fallback.
    pub default_type: Option<String>,
}

impl Default for ContentTypes {
    fn default() -> Self {
        let mut map = BTreeMap::new();
        for (ext, mime) in [
            ("html", "text/html; charset=utf-8"),
            ("htm", "text/html; charset=utf-8"),
            ("css", "text/css; charset=utf-8"),
            ("js", "text/javascript; charset=utf-8"),
            ("txt", "text/plain; charset=utf-8"),
            ("json", "application/json"),
            ("svg", "image/svg+xml"),
            ("png", "image/png"),
            ("jpg", "image/jpeg"),
            ("jpeg", "image/jpeg"),
            ("gif", "image/gif"),
            ("xml", "text/xml"),
            ("xsl", "text/xml"),
            ("webp", "image/webp"),
        ] {
            map.insert(ext.to_string(), mime.to_string());
        }
        Self {
            map: Arc::new(map),
            default_type: None,
        }
    }
}

impl ContentTypes {
    /// Content-Type для пути: берётся последнее расширение (`.HTML` и `.html`
    /// равноправны). Для файла без расширения или с неизвестным расширением
    /// возвращается `default_type`, а без него — встроенный fallback.
    pub fn for_path(&self, path: &Path) -> &str {
        path.extension()
            .and_then(|ext| ext.to_str())
            .map(str::to_ascii_lowercase)
            .and_then(|ext| self.map.get(ext.as_str()).map(String::as_str))
            .or(self.default_type.as_deref())
            .unwrap_or(FALLBACK_CONTENT_TYPE)
    }
}

/// Политика `expires` из `ngx_http_headers_module`. Время в секундах:
/// `Access`/`Modified` — относительное (может быть отрицательным),
/// `Daily` — секунды от локальной полуночи для `@15h30m`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Expires {
    #[default]
    Off,
    Access(i64),
    Modified(i64),
    Daily(i64),
    Epoch,
    Max,
}

/// Ответ клиенту: сжатие, диапазоны, скорость, свои заголовки, keepalive.
#[derive(Debug, Clone)]
pub struct Reply {
    pub gzip: Gzip,
    pub gzip_static: GzipStatic,
    pub expires: Expires,
    pub max_ranges: u32,
    pub limit_rate: u64,
    pub limit_rate_after: u64,
    pub headers: Vec<AddHeader>,
    pub keepalive_timeout: Duration,
    pub keepalive_requests: u32,
    /// 0 — нарезка выключена. Иначе размер куска для `slice`.
    pub slice: u64,
    pub body: BodyEdit,
    /// Таблица MIME из `types` (вместе со встроенной) и `default_type`.
    pub types: ContentTypes,
    /// Действующие `access_log` этого контекста (пусто — `off`). Наследуются
    /// из http/server, если на уровне нет собственных директив.
    pub access_logs: Vec<Arc<AccessLogSink>>,
    /// nginx-style error_log этого контекста (наследуется http → server →
    /// location; `None` — отдельного приёмника нет).
    pub error_log: Option<ErrorLog>,
}

impl Default for Reply {
    fn default() -> Self {
        Self {
            gzip: Gzip::default(),
            gzip_static: GzipStatic::Off,
            expires: Expires::Off,
            max_ranges: u32::MAX,
            limit_rate: 0,
            limit_rate_after: 0,
            headers: Vec::new(),
            keepalive_timeout: Duration::from_secs(75),
            keepalive_requests: 1000,
            slice: 0,
            body: BodyEdit::default(),
            types: ContentTypes::default(),
            access_logs: Vec::new(),
            error_log: None,
        }
    }
}

/// Правка тела ответа: одна замена, вставка файла, charset и урезанный SSI.
#[derive(Debug, Clone)]
pub struct BodyEdit {
    pub sub_search: Option<String>,
    pub sub_replacement: crate::vars::Template,
    pub sub_once: bool,
    pub sub_types: Vec<String>,
    pub before: Option<String>,
    pub after: Option<String>,
    pub charset_utf8: bool,
    pub ssi: bool,
    pub jail: Option<BodyJail>,
    /// Путь запроса после decode. Нужен SSI `file`, чтобы остаться рядом с документом.
    pub doc_uri: String,
}

/// Каталог location, из которого читаются вставки и SSI. Тот же `root`/`alias`, что у файлов.
#[derive(Debug, Clone)]
pub struct BodyJail {
    pub base: FileBase,
    pub kind: LocationKind,
}

impl Default for BodyEdit {
    fn default() -> Self {
        Self {
            sub_search: None,
            sub_replacement: crate::vars::Template::literal(""),
            sub_once: true,
            sub_types: vec!["text/html".to_string()],
            before: None,
            after: None,
            charset_utf8: false,
            ssi: false,
            jail: None,
            doc_uri: String::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Gzip {
    pub on: bool,
    /// `gunzip on`: разжимать ответы `Content-Encoding: gzip` для клиентов,
    /// которым nginx не отдал бы gzip (`gzip_ok` не выполняется).
    pub gunzip: bool,
    pub level: u32,
    pub min_length: u64,
    pub types: Vec<String>,
    pub vary: bool,
    /// 10 — HTTP/1.0 и новее, 11 — только HTTP/1.1.
    pub http_version: u8,
    pub proxied_any: bool,
    pub disable: Vec<regex::Regex>,
}

impl Default for Gzip {
    fn default() -> Self {
        Self {
            on: false,
            gunzip: false,
            level: 1,
            min_length: 20,
            types: vec!["text/html".to_string()],
            vary: false,
            http_version: 11,
            proxied_any: false,
            disable: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GzipStatic {
    Off,
    On,
    Always,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddHeader {
    pub name: String,
    pub value: crate::vars::Template,
    pub always: bool,
}

#[derive(Debug, Clone)]
pub enum LocationKind {
    Exact(String),
    Prefix {
        path: String,
        skip_regex: bool,
    },
    Regex {
        ignore_case: bool,
        compiled: regex::Regex,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Files {
    pub base: FileBase,
    pub index: Vec<String>,
    pub try_files: Vec<TryItem>,
    pub error_page: BTreeMap<u16, String>,
}

/// Каталог, внутри которого режется URI. `alias` отрезает совпавший префикс
/// location, `root` оставляет путь целиком. `..` наружу не выходит.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FileBase {
    Root(PathBuf),
    Alias(PathBuf),
}

impl FileBase {
    pub fn path(&self) -> &Path {
        match self {
            Self::Root(path) | Self::Alias(path) => path,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TryItem {
    Uri,
    UriDir,
    Status(u16),
    File(String),
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("не удалось прочитать {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("конфиг не разобран: {0}")]
    Parse(String),
    #[error("{0}")]
    Invalid(String),
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: String,
    max_connections: u32,
    max_header_bytes: u64,
    max_body_bytes: u64,
    read_timeout_secs: u64,
    write_timeout_secs: u64,
    shutdown_timeout_secs: u64,
    root: Option<String>,
    alias: Option<String>,
    index: Option<Vec<String>>,
    try_files: Option<Vec<String>>,
    error_page: Option<BTreeMap<String, String>>,
    server: Option<Vec<RawServer>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServer {
    names: Option<Vec<String>>,
    default: Option<bool>,
    root: Option<String>,
    alias: Option<String>,
    index: Option<Vec<String>>,
    try_files: Option<Vec<String>>,
    error_page: Option<BTreeMap<String, String>>,
    location: Option<Vec<RawLocation>>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawLocation {
    exact: Option<String>,
    prefix: Option<String>,
    prefix_only: Option<String>,
    regex: Option<String>,
    regex_ignore_case: Option<String>,
    root: Option<String>,
    alias: Option<String>,
    index: Option<Vec<String>>,
    try_files: Option<Vec<String>>,
    error_page: Option<BTreeMap<String, String>>,
}

pub fn load(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    nginx_conf::load(path.as_ref())
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn parse(text: &str) -> Result<Config, ConfigError> {
    let raw: RawConfig = toml::from_str(text).map_err(|err| ConfigError::Parse(err.to_string()))?;
    raw.try_into()
}

impl TryFrom<RawConfig> for Config {
    type Error = ConfigError;

    fn try_from(raw: RawConfig) -> Result<Self, Self::Error> {
        let listen = raw.listen.parse::<SocketAddr>().map_err(|_| {
            ConfigError::Invalid(format!("listen: не адрес сокета ({})", raw.listen))
        })?;
        Ok(Self {
            listen,
            max_connections: in_range("max_connections", raw.max_connections, 1, MAX_CONNECTIONS)?,
            max_header_bytes: in_range(
                "max_header_bytes",
                raw.max_header_bytes,
                MIN_HEADER_BYTES,
                MAX_HEADER_BYTES,
            )?,
            max_body_bytes: in_range("max_body_bytes", raw.max_body_bytes, 1, MAX_BODY_BYTES)?,
            read_timeout: timeout("read_timeout_secs", raw.read_timeout_secs)?,
            write_timeout: timeout("write_timeout_secs", raw.write_timeout_secs)?,
            shutdown_timeout: timeout("shutdown_timeout_secs", raw.shutdown_timeout_secs)?,
            sites: sites_from(&raw)?,
            tls: None,
            others: Vec::new(),
            challenges: crate::acme::ChallengeBoard::new(),
            acme: Vec::new(),
            zones: Arc::new(crate::access::Zones::default()),
            http_vars: Arc::new(crate::vars::HttpVars::default()),
            http2: Http2::default(),
            http3: Http3::default(),
            serve_http: true,
            stream: crate::stream::Runtime::default(),
            mail: crate::mail::Runtime::default(),
            warnings: Vec::new(),
            error_log: None,
        })
    }
}

fn sites_from(raw: &RawConfig) -> Result<Vec<Site>, ConfigError> {
    let top_files = file_args(
        &raw.root,
        &raw.alias,
        &raw.index,
        &raw.try_files,
        &raw.error_page,
    );
    if raw.server.is_some() && top_files.any() {
        return Err(ConfigError::Invalid(
            "корневые каталоги и server заданы одновременно".into(),
        ));
    }
    if let Some(servers) = &raw.server {
        if servers.is_empty() {
            return Err(ConfigError::Invalid("server пуст".into()));
        }
        return parse_servers(servers);
    }
    if !top_files.any() {
        return Ok(Vec::new());
    }
    let files = build_files(&top_files, None)?;
    Ok(vec![implicit_site(files)])
}

struct FileArgs<'a> {
    root: &'a Option<String>,
    alias: &'a Option<String>,
    index: &'a Option<Vec<String>>,
    try_files: &'a Option<Vec<String>>,
    error_page: &'a Option<BTreeMap<String, String>>,
}

impl FileArgs<'_> {
    fn any(&self) -> bool {
        self.root.is_some()
            || self.alias.is_some()
            || self.index.is_some()
            || self.try_files.is_some()
            || self.error_page.is_some()
    }
}

fn file_args<'a>(
    root: &'a Option<String>,
    alias: &'a Option<String>,
    index: &'a Option<Vec<String>>,
    try_files: &'a Option<Vec<String>>,
    error_page: &'a Option<BTreeMap<String, String>>,
) -> FileArgs<'a> {
    FileArgs {
        root,
        alias,
        index,
        try_files,
        error_page,
    }
}

fn implicit_site(files: Files) -> Site {
    Site {
        names: Vec::new(),
        default: true,
        locations: vec![Location {
            kind: LocationKind::Prefix {
                path: "/".to_string(),
                skip_regex: false,
            },
            files: Some(files),
            proxy: None,
            grpc: None,
            app: None,
            reply: Reply::default(),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            extra: crate::extra::Extra::default(),
        }],
        redirect: None,
        reply: Reply::default(),
        access: crate::access::Access::default(),
        script: Vec::new(),
        rewrite_log: false,
    }
}

fn parse_servers(raw_servers: &[RawServer]) -> Result<Vec<Site>, ConfigError> {
    let mut sites = Vec::with_capacity(raw_servers.len());
    let mut seen_names = BTreeMap::<String, ()>::new();
    let mut defaults = 0u32;
    for raw in raw_servers {
        let names = normalize_names(raw.names.as_deref().unwrap_or(&[]))?;
        for name in &names {
            if seen_names.insert(name.clone(), ()).is_some() {
                return Err(ConfigError::Invalid(format!(
                    "имя сервера повторяется ({name})"
                )));
            }
        }
        let is_default = raw.default.unwrap_or(false);
        if is_default {
            defaults += 1;
        }
        let own = file_args(
            &raw.root,
            &raw.alias,
            &raw.index,
            &raw.try_files,
            &raw.error_page,
        );
        let inherited = if own.any() {
            Some(build_files(&own, None)?)
        } else {
            None
        };
        let locations = if raw
            .location
            .as_ref()
            .map(|items| items.is_empty())
            .unwrap_or(true)
        {
            let files = inherited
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
                reply: Reply::default(),
                access: crate::access::Access::default(),
                script: Vec::new(),
                rewrite_log: false,
                extra: crate::extra::Extra::default(),
            }]
        } else {
            raw.location
                .as_ref()
                .expect("location не пуст")
                .iter()
                .map(|location| parse_location(location, inherited.as_ref()))
                .collect::<Result<Vec<_>, _>>()?
        };
        sites.push(Site {
            names,
            default: is_default,
            locations,
            redirect: None,
            reply: Reply::default(),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
        });
    }
    if defaults > 1 {
        return Err(ConfigError::Invalid(
            "серверов по умолчанию больше одного".into(),
        ));
    }
    if defaults == 0 {
        sites[0].default = true;
    }
    Ok(sites)
}

fn parse_location(raw: &RawLocation, inherited: Option<&Files>) -> Result<Location, ConfigError> {
    let kind = location_kind(raw)?;
    if matches!(kind, LocationKind::Regex { .. }) && raw.alias.is_some() {
        return Err(ConfigError::Invalid(
            "alias у регулярного location не задаётся".into(),
        ));
    }
    let own = file_args(
        &raw.root,
        &raw.alias,
        &raw.index,
        &raw.try_files,
        &raw.error_page,
    );
    let files = if own.any() {
        build_files(&own, inherited)?
    } else {
        inherited
            .cloned()
            .ok_or_else(|| ConfigError::Invalid("location без каталога".into()))?
    };
    Ok(Location {
        kind,
        files: Some(files),
        proxy: None,
        grpc: None,
        app: None,
        reply: Reply::default(),
        access: crate::access::Access::default(),
        script: Vec::new(),
        rewrite_log: false,
        extra: crate::extra::Extra::default(),
    })
}

fn location_kind(raw: &RawLocation) -> Result<LocationKind, ConfigError> {
    let chosen = [
        raw.exact.as_ref(),
        raw.prefix.as_ref(),
        raw.prefix_only.as_ref(),
        raw.regex.as_ref(),
        raw.regex_ignore_case.as_ref(),
    ]
    .into_iter()
    .filter(|value| value.is_some())
    .count();
    if chosen != 1 {
        return Err(ConfigError::Invalid(
            "location: нужен один из exact, prefix, prefix_only, regex, regex_ignore_case".into(),
        ));
    }
    if let Some(path) = &raw.exact {
        return Ok(LocationKind::Exact(check_location_path(path)?));
    }
    if let Some(path) = &raw.prefix {
        return Ok(LocationKind::Prefix {
            path: check_location_path(path)?,
            skip_regex: false,
        });
    }
    if let Some(path) = &raw.prefix_only {
        return Ok(LocationKind::Prefix {
            path: check_location_path(path)?,
            skip_regex: true,
        });
    }
    if let Some(pattern) = &raw.regex {
        return Ok(LocationKind::Regex {
            ignore_case: false,
            compiled: compile_regex(pattern, false)?,
        });
    }
    let pattern = raw.regex_ignore_case.as_ref().expect("один вид location");
    Ok(LocationKind::Regex {
        ignore_case: true,
        compiled: compile_regex(pattern, true)?,
    })
}

fn compile_regex(pattern: &str, ignore_case: bool) -> Result<regex::Regex, ConfigError> {
    if pattern.is_empty() {
        return Err(ConfigError::Invalid("regex: пустое выражение".into()));
    }
    if has_pcre_backref(pattern) {
        return Err(ConfigError::Invalid(format!(
            "regex: обратная ссылка PCRE не поддерживается ({pattern})"
        )));
    }
    regex::RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|err| ConfigError::Invalid(format!("regex: выражение не разобрано ({err})")))
}

fn has_pcre_backref(pattern: &str) -> bool {
    let bytes = pattern.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'(' && pattern[index..].starts_with("(?P=") {
            return true;
        }
        if bytes[index] != b'\\' {
            index += 1;
            continue;
        }
        let Some(next) = bytes.get(index + 1).copied() else {
            return false;
        };
        if next == b'\\' {
            index += 2;
            continue;
        }
        if next.is_ascii_digit() && next != b'0' {
            return true;
        }
        if next == b'g' || next == b'k' {
            return true;
        }
        index += 2;
    }
    false
}

fn normalize_names(names: &[String]) -> Result<Vec<String>, ConfigError> {
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let lowered = name.to_ascii_lowercase();
        if lowered.is_empty()
            || lowered.contains([' ', '/', '\\', '*', '\0'])
            || lowered.contains(':')
        {
            return Err(ConfigError::Invalid(format!("имя сервера ({name})")));
        }
        out.push(lowered);
    }
    Ok(out)
}

fn check_location_path(path: &str) -> Result<String, ConfigError> {
    if !path.starts_with('/')
        || path.contains(['\\', '\0'])
        || path.split('/').any(|part| part == "..")
    {
        return Err(ConfigError::Invalid(format!("location: путь {path}")));
    }
    Ok(path.to_string())
}

fn build_files(own: &FileArgs<'_>, inherited: Option<&Files>) -> Result<Files, ConfigError> {
    if own.root.is_some() && own.alias.is_some() {
        return Err(ConfigError::Invalid(
            "root и alias заданы одновременно".into(),
        ));
    }
    let base = if let Some(path) = own.root {
        FileBase::Root(check_dir("root", path)?)
    } else if let Some(path) = own.alias {
        FileBase::Alias(check_dir("alias", path)?)
    } else if let Some(parent) = inherited {
        parent.base.clone()
    } else {
        return Err(ConfigError::Invalid(
            "index, try_files и error_page задаются вместе с root или alias".into(),
        ));
    };
    let index = match own.index {
        None => inherited
            .map(|parent| parent.index.clone())
            .unwrap_or_else(|| vec!["index.html".to_string()]),
        Some(names) if names.is_empty() => {
            return Err(ConfigError::Invalid("index пуст".into()));
        }
        Some(names) => {
            for name in names {
                check_index(name)?;
            }
            names.clone()
        }
    };
    let try_files = match own.try_files {
        None => inherited
            .map(|parent| parent.try_files.clone())
            .unwrap_or_else(|| vec![TryItem::Uri, TryItem::UriDir, TryItem::Status(404)]),
        Some(items) if items.is_empty() => {
            return Err(ConfigError::Invalid("try_files пуст".into()));
        }
        Some(items) => items
            .iter()
            .map(|item| parse_try_item(item))
            .collect::<Result<_, _>>()?,
    };
    let error_page = match own.error_page {
        None => inherited
            .map(|parent| parent.error_page.clone())
            .unwrap_or_default(),
        Some(map) => parse_error_page(map)?,
    };
    Ok(Files {
        base,
        index,
        try_files,
        error_page,
    })
}

fn check_dir(name: &str, path: &str) -> Result<PathBuf, ConfigError> {
    if path.is_empty() || path.contains('\0') {
        return Err(ConfigError::Invalid(format!("{name}: пустой путь")));
    }
    Ok(PathBuf::from(path))
}

fn check_index(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '%', '\0', ':'])
    {
        return Err(ConfigError::Invalid(format!(
            "index: имя файла без каталога ({name})"
        )));
    }
    Ok(())
}

fn parse_try_item(item: &str) -> Result<TryItem, ConfigError> {
    match item {
        "$uri" => Ok(TryItem::Uri),
        "$uri/" => Ok(TryItem::UriDir),
        other if other.starts_with('=') => {
            let code: u16 = other[1..]
                .parse()
                .map_err(|_| ConfigError::Invalid(format!("try_files: не код ответа ({other})")))?;
            if !(100..600).contains(&code) {
                return Err(ConfigError::Invalid(format!(
                    "try_files: код {code} вне диапазона"
                )));
            }
            Ok(TryItem::Status(code))
        }
        other if safe_uri_path(other) => Ok(TryItem::File(other.to_string())),
        other => Err(ConfigError::Invalid(format!(
            "try_files: неподдерживаемый элемент {other}"
        ))),
    }
}

fn parse_error_page(map: &BTreeMap<String, String>) -> Result<BTreeMap<u16, String>, ConfigError> {
    let mut out = BTreeMap::new();
    for (key, value) in map {
        let code: u16 = key
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("error_page: не код ({key})")))?;
        if !(100..600).contains(&code) {
            return Err(ConfigError::Invalid(format!(
                "error_page: код {code} вне диапазона"
            )));
        }
        if !safe_uri_path(value) {
            return Err(ConfigError::Invalid(format!("error_page: путь {value}")));
        }
        out.insert(code, value.clone());
    }
    Ok(out)
}

fn safe_uri_path(path: &str) -> bool {
    if !path.starts_with('/') || path.contains(['\\', '%', '\0']) {
        return false;
    }
    path.split('/')
        .skip(1)
        .all(|part| !part.is_empty() && part != "." && part != ".." && !part.contains(':'))
}

fn in_range<T>(name: &str, value: T, min: T, max: T) -> Result<T, ConfigError>
where
    T: PartialOrd + std::fmt::Display + Copy,
{
    if value < min || value > max {
        return Err(ConfigError::Invalid(format!(
            "{name} должен быть от {min} до {max}, получено {value}"
        )));
    }
    Ok(value)
}

fn timeout(name: &str, secs: u64) -> Result<Duration, ConfigError> {
    Ok(Duration::from_secs(in_range(
        name,
        secs,
        MIN_TIMEOUT_SECS,
        MAX_TIMEOUT_SECS,
    )?))
}

#[cfg(test)]
mod tests {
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
}
