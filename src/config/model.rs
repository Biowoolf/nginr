use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use super::logs::{AccessLogSink, ErrorLog};

pub use crate::tls::TlsSetup;
pub use crate::vars::ReturnTo;

#[derive(Debug, Clone)]
pub struct Endpoint {
    pub listen: SocketAddr,
    pub sites: Vec<Site>,
    pub tls: Option<TlsSetup>,
    pub http2: Http2,
    pub http3: Http3,
    /// `listen ... proxy_protocol`: перед HTTP на этом слушающем TCP
    /// обязателен заголовок PROXY protocol. Поддерживается только plain HTTP
    /// (без ssl/quic/http3); parser отвергает несовместимые комбинации.
    pub proxy_protocol: bool,
    /// `listen ... backlog=N`. `None` — системное значение bind.
    pub backlog: Option<u32>,
    /// `listen ... ipv6only=on|off`. `None` — значение ОС/токийского bind.
    pub ipv6only: Option<bool>,
    /// `listen ... reuseport`.
    pub reuseport: bool,
    /// `listen ... rcvbuf=size`. `None` — буфер ОС.
    pub rcvbuf: Option<usize>,
    /// `listen ... sndbuf=size`. `None` — буфер ОС.
    pub sndbuf: Option<usize>,
    /// `listen ... so_keepalive=...`. `None` — не задано.
    pub so_keepalive: Option<KeepAlive>,
}

/// `listen ... so_keepalive=on|off|idle:intvl:cnt`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeepAlive {
    Off,
    On,
    Timed {
        idle: Option<u32>,
        interval: Option<u32>,
        count: Option<u32>,
    },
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
    /// Server-level extra-настройки (для rewrite-фазы до выбора location).
    pub extra: crate::extra::Extra,
    pub redirect: Option<crate::vars::ReturnTo>,
    pub reply: Arc<Reply>,
    pub access: crate::access::Access,
    pub script: Vec<crate::vars::Op>,
    pub rewrite_log: bool,
}

#[derive(Debug, Clone)]
pub struct Location {
    pub kind: LocationKind,
    pub files: Option<Files>,
    pub proxy: Option<crate::proxy::Proxy>,
    pub grpc: Option<crate::grpc::Grpc>,
    pub app: Option<crate::apps::App>,
    pub reply: Arc<Reply>,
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

/// `server_tokens`: состав заголовка `Server`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ServerTokens {
    /// `nginr/<версия>` — значение по умолчанию.
    #[default]
    On,
    /// Только имя продукта `nginr`, без версии.
    Off,
    /// Версия и информация сборки (`nginr/<версия> (build)` или `(commit <hash>)`).
    Build,
}

/// `if_modified_since`: сравнение `Last-Modified` с `If-Modified-Since`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum IfModifiedSince {
    /// Игнорировать `If-Modified-Since`.
    Off,
    /// 304 только при точном совпадении времени.
    #[default]
    Exact,
    /// 304, если время в заголовке не раньше `Last-Modified`.
    Before,
}

/// `disable_symlinks`: запрет обхода символических ссылок в статике.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DisableSymlinks {
    /// Ссылки разрешены (с прежним ограничением выхода за корень).
    #[default]
    Off,
    /// Запретить любую ссылку в проверяемой части пути.
    On,
    /// Запретить ссылку, владелец которой отличается от владельца цели (Unix).
    IfNotOwner,
}

/// Ядровые HTTP-переключатели (`ngx_http_core_module`). Наследуются
/// http → server → location; `merge_slashes`, `underscores_in_headers` и
/// `ignore_invalid_headers` по контекстам nginx допустимы только в http/server
/// и проверяются на уровне сервера.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpCore {
    pub server_tokens: ServerTokens,
    pub etag: bool,
    pub if_modified_since: IfModifiedSince,
    pub absolute_redirect: bool,
    pub port_in_redirect: bool,
    pub server_name_in_redirect: bool,
    pub recursive_error_pages: bool,
    pub disable_symlinks: DisableSymlinks,
    /// `from=part` для `disable_symlinks`; литеральный путь без переменных.
    pub disable_symlinks_from: Option<PathBuf>,
    pub merge_slashes: bool,
    pub underscores_in_headers: bool,
    pub ignore_invalid_headers: bool,
    pub chunked_transfer_encoding: bool,
    /// `sendfile on|off`. nginx default off.
    pub sendfile: bool,
    /// `sendfile_max_chunk`. nginx default 2m; `0` в nginx снимал лимит до 1.21.4,
    /// у нас default 2m и `0` не принимается.
    pub sendfile_max_chunk: u64,
    /// `small_file_cache_valid`: окно без повторной сверки мелкого файла.
    /// `None` — `off`, сверка на каждый запрос. По умолчанию 500 мс.
    pub small_file_cache_valid: Option<Duration>,
}

impl Default for HttpCore {
    fn default() -> Self {
        Self {
            server_tokens: ServerTokens::On,
            etag: true,
            if_modified_since: IfModifiedSince::Exact,
            absolute_redirect: true,
            port_in_redirect: true,
            server_name_in_redirect: false,
            recursive_error_pages: false,
            disable_symlinks: DisableSymlinks::Off,
            disable_symlinks_from: None,
            merge_slashes: true,
            underscores_in_headers: false,
            ignore_invalid_headers: true,
            chunked_transfer_encoding: true,
            sendfile: false,
            sendfile_max_chunk: 2 * 1024 * 1024,
            small_file_cache_valid: Some(Duration::from_millis(500)),
        }
    }
}

/// Ответ клиенту: сжатие, диапазоны, скорость, свои заголовки, keepalive.
#[derive(Debug, Clone)]
pub struct Reply {
    /// Ядровые переключатели сервера/локации.
    pub core: HttpCore,
    /// Буферизация входного тела клиента (`client_body_buffer_size` /
    /// `client_body_temp_path`). Наследуется http → server → location.
    pub client_body: ClientBody,
    pub gzip: Gzip,
    pub gzip_static: GzipStatic,
    pub expires: Expires,
    pub max_ranges: u32,
    pub limit_rate: u64,
    pub limit_rate_after: u64,
    pub headers: Vec<AddHeader>,
    /// `add_trailer`: поля в конце тела, не в заголовках ответа.
    pub trailers: Vec<AddHeader>,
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
            core: HttpCore::default(),
            client_body: ClientBody::default(),
            gzip: Gzip::default(),
            gzip_static: GzipStatic::Off,
            expires: Expires::Off,
            max_ranges: u32::MAX,
            limit_rate: 0,
            limit_rate_after: 0,
            headers: Vec::new(),
            trailers: Vec::new(),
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

/// Параметры буферизации клиентского тела запроса.
///
/// `buffer_size` — сколько байт держать в памяти до вытеснения во временный
/// файл. Каталог `temp_path` создаётся лениво только при вытеснении; вложенные
/// каталоги `temp_levels` строятся из хвоста случайного имени файла.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientBody {
    pub buffer_size: usize,
    pub temp_path: PathBuf,
    pub temp_levels: Vec<usize>,
}

fn unique_client_temp_path() -> PathBuf {
    use ring::rand::SecureRandom as _;
    use std::fmt::Write as _;
    let mut raw = [0u8; 16];
    let suffix = match ring::rand::SystemRandom::new().fill(&mut raw) {
        Ok(()) => {
            let mut out = String::with_capacity(32);
            for byte in raw {
                let _ = write!(&mut out, "{byte:02x}");
            }
            out
        }
        Err(_) => {
            use std::sync::atomic::{AtomicU64, Ordering};
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let counter = COUNTER.fetch_add(1, Ordering::Relaxed);
            let nanos = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_nanos())
                .unwrap_or(0);
            format!("{}-{nanos:x}-{counter:x}", std::process::id())
        }
    };
    std::env::temp_dir().join(format!("nginr-client-temp-{suffix}"))
}

impl Default for ClientBody {
    fn default() -> Self {
        Self {
            // nginx: 16k на 64-bit, 8k на 32-bit.
            buffer_size: if usize::BITS >= 64 {
                16 * 1024
            } else {
                8 * 1024
            },
            // В nginx это путь относительно префикса; у нас префикса нет,
            // поэтому по умолчанию берётся уникальный приватный каталог в
            // системном каталоге временных файлов.
            temp_path: unique_client_temp_path(),
            temp_levels: vec![1, 2],
        }
    }
}

/// Пара `sub_filter`: что искать (уже приведённый к нижнему регистру шаблон)
/// и чем заменить. Обе части могут содержать переменные; в `bake_reply` они
/// раскрываются в литералы один раз на запрос.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubFilter {
    pub search: crate::vars::Template,
    pub replacement: crate::vars::Template,
}

/// Bounded request snapshot used by the SSI runtime for `$uri`, `$args`,
/// `$request_uri`, `$request_method`, `$document_root` and `$http_*`.
///
/// Header names are stored lower-case with `-` normalized to `_`, matching
/// nginx `$http_*` lookup. Repeated header values are joined with `", "`.
/// The snapshot deliberately includes credential headers when present because
/// nginx exposes them as `$http_authorization` / `$http_cookie`; this struct
/// therefore contains sensitive request data and must not be logged.
#[derive(Clone, Default)]
pub(crate) struct SsiRequestSnapshot {
    pub uri: String,
    pub args: String,
    pub request_uri: String,
    pub method: String,
    pub document_root: String,
    pub headers: Vec<(String, String)>,
}

impl std::fmt::Debug for SsiRequestSnapshot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let header_names: Vec<&str> = self.headers.iter().map(|(name, _)| name.as_str()).collect();
        f.debug_struct("SsiRequestSnapshot")
            .field("uri", &self.uri)
            .field("args", &self.args)
            .field("request_uri", &self.request_uri)
            .field("method", &self.method)
            .field("document_root", &self.document_root)
            .field("headers", &header_names)
            .finish()
    }
}

/// Правка тела ответа: замены `sub_filter`, вставка файла, charset и урезанный SSI.
#[derive(Debug, Clone)]
pub struct BodyEdit {
    pub sub_filters: Vec<SubFilter>,
    pub sub_once: bool,
    /// `sub_filter_last_modified on`: сохранить Last-Modified и ослабить ETag
    /// (nginx `ngx_http_weak_etag`) вместо удаления обоих заголовков.
    pub sub_last_modified: bool,
    pub sub_types: Vec<String>,
    /// `ssi_types`: MIME-типы, для которых включается SSI-фильтр (плюс text/html).
    pub ssi_types: Vec<String>,
    /// `ssi_value_length`: максимальная длина значения параметра SSI-команды.
    pub ssi_value_length: usize,
    /// `ssi_silent_errors on`: не вставлять errmsg в тело. По умолчанию off.
    pub ssi_silent_errors: bool,
    /// `ssi_last_modified on`: сохранить Last-Modified после SSI. По умолчанию off.
    pub ssi_last_modified: bool,
    /// `ssi_min_file_chunk`: порог sendfile для куска SSI. nginx default 1k.
    pub ssi_min_file_chunk: usize,
    /// `addition_types`: MIME-типы, для которых применяются add_before/add_after.
    pub addition_types: Vec<String>,
    pub before: Option<String>,
    pub after: Option<String>,
    /// Шаблон `add_before_body`, если URI содержит `$`. Иначе `None`.
    pub before_template: Option<crate::vars::Template>,
    /// Шаблон `add_after_body`, если URI содержит `$`. Иначе `None`.
    pub after_template: Option<crate::vars::Template>,
    /// `charset NAME`: целевая кодировка; `None` — `charset off` (значение по
    /// умолчанию). Имя хранится как задано в конфиге (nginx пишет его в
    /// `Content-Type` без нормализации регистра).
    pub charset: Option<String>,
    /// Устаревший флаг `charset utf-8` (оставлен для тестов/совместимости).
    /// Эквивалентен `charset = Some("utf-8")`; разбор конфига выставляет оба.
    pub charset_utf8: bool,
    /// `source_charset NAME`: кодировка исходного тела, если в ответе нет
    /// `charset` в `Content-Type`. `None` — не задана (nginx `off`).
    pub source_charset: Option<String>,
    /// `override_charset on`: перекодировать ответ, у которого в
    /// `Content-Type` уже есть `charset`, используя его как исходную кодировку.
    pub override_charset: bool,
    /// `charset_types`: MIME-типы, к которым применяется `charset`, когда в
    /// ответе нет `charset`. По умолчанию список nginx.
    pub charset_types: Vec<String>,
    /// Пользовательские таблицы `charset_map from to { ... }` (только http).
    /// Имеют приоритет над встроенными направлениями `encoding_rs` для пары
    /// `from`→`to` и обратного направления.
    pub charset_maps: Vec<CharsetMap>,
    pub ssi: bool,
    pub jail: Option<BodyJail>,
    /// Путь запроса после decode. Нужен SSI `file`, чтобы остаться рядом с документом.
    pub doc_uri: String,
    /// Снимок request-переменных для SSI. У `BodyEdit::default()` пуст, поэтому
    /// standalone/unit-вызовы без запроса получают пустые значения builtins.
    pub(crate) ssi_request: SsiRequestSnapshot,
}

impl BodyEdit {
    /// Populate the per-request SSI snapshot. `document_root` may be empty when
    /// the location has no root/alias context; header names are expected to be
    /// normalized by the producer (lower-case, `-` changed to `_`).
    pub fn set_ssi_request_snapshot(
        &mut self,
        uri: String,
        args: String,
        request_uri: String,
        method: String,
        document_root: String,
        headers: Vec<(String, String)>,
    ) {
        self.ssi_request = SsiRequestSnapshot {
            uri,
            args,
            request_uri,
            method,
            document_root,
            headers,
        };
    }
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
            sub_filters: Vec::new(),
            sub_once: true,
            sub_last_modified: false,
            sub_types: vec!["text/html".to_string()],
            ssi_types: vec!["text/html".to_string()],
            ssi_value_length: DEFAULT_SSI_VALUE_LENGTH,
            ssi_silent_errors: false,
            ssi_last_modified: false,
            ssi_min_file_chunk: 1024,
            addition_types: vec!["text/html".to_string()],
            before: None,
            after: None,
            before_template: None,
            after_template: None,
            charset: None,
            charset_utf8: false,
            source_charset: None,
            override_charset: false,
            charset_types: crate::reply::charset::default_types(),
            charset_maps: Vec::new(),
            ssi: false,
            jail: None,
            doc_uri: String::new(),
            ssi_request: SsiRequestSnapshot::default(),
        }
    }
}

/// Пользовательская байтовая таблица `charset_map from to { ... }` из nginx.
///
/// Хранится в уже собранном виде: прямое направление `from`→`to` — для
/// каждого байта `from` до 4 байт `to`; для `to = utf-8` это UTF-8
/// последовательность одного символа BMP (1..=3 байт), иначе ровно один байт.
/// Обратное направление для `to = utf-8` идёт по кодовым точкам BMP
/// (`reverse_codepoints`), для остальных целей — по байтам (`reverse`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharsetMap {
    /// Имя исходной кодировки как в конфиге.
    pub from: String,
    /// Имя целевой кодировки как в конфиге.
    pub to: String,
    /// Целевая кодировка — UTF-8 (nginx разрешает многобайтные значения
    /// только для неё).
    pub to_utf8: bool,
    pub forward: [[u8; 4]; 256],
    pub forward_len: [u8; 256],
    /// `to`→`from` по байтам; используется, когда `to` не UTF-8.
    pub reverse: [u8; 256],
    /// `to = utf-8`: кодовая точка BMP → байт `from`, по возрастанию.
    pub reverse_codepoints: Vec<(u16, u8)>,
}

/// В nginx `ngx_http_ssi_merge_loc_conf` по умолчанию передаёт в
/// `ngx_conf_merge_size_value` значение 255 (документация модуля указывает 256:
/// это размер буфера вместе с завершающим NUL). Парсер сравнивает `len` со
/// `value_len` до записи байта, поэтому значение длиной 255 принимается, а 256 —
/// уже нет.
pub const DEFAULT_SSI_VALUE_LENGTH: usize = 255;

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
    /// Candidate `$uri`: exists as a regular file.
    Uri,
    /// Candidate `$uri/`: exists as a directory.
    UriDir,
    /// Final argument `=code`.
    Status(u16),
    /// Literal or variable-template regular-file candidate (see runtime try_text).
    File(String),
    /// Literal directory candidate; the trailing slash was stripped.
    FileDir(String),
    /// Final URI fallback, applied with an internal redirect.
    Fallback(String),
}
