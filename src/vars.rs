//! Переменные запроса. Подстановка копирует строку и не разбирает результат как конфиг.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use hyper::HeaderMap;
use serde::Deserialize;

use crate::access::Net;
use crate::config::{FileBase, LocationKind};
use crate::extra::SecureLink;

const MAX_EXPAND: usize = 1024 * 1024;
const MAX_URI: usize = 8 * 1024;
const MAX_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Template {
    pieces: Vec<Piece>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Piece {
    Text(String),
    Var(String),
    Capture(u8),
}

impl Template {
    pub fn literal(text: impl Into<String>) -> Self {
        let text = text.into();
        if text.is_empty() {
            Self { pieces: Vec::new() }
        } else {
            Self {
                pieces: vec![Piece::Text(text)],
            }
        }
    }

    pub fn as_static(&self) -> Option<&str> {
        match self.pieces.as_slice() {
            [] => Some(""),
            [Piece::Text(text)] => Some(text.as_str()),
            _ => None,
        }
    }

    /// Черновик адреса для `return` с перенаправлением: переменные заменены заглушками.
    pub fn mentions(&self, name: &str) -> bool {
        self.pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Var(var) if var == name))
    }

    pub fn redirect_shape_ok(&self) -> bool {
        if self
            .pieces
            .iter()
            .any(|piece| matches!(piece, Piece::Var(_) | Piece::Capture(_)))
        {
            return true;
        }
        let mut flat = String::new();
        for piece in &self.pieces {
            match piece {
                Piece::Text(text) => flat.push_str(text),
                Piece::Var(name) if name == "scheme" => flat.push_str("http"),
                Piece::Var(name)
                    if matches!(name.as_str(), "uri" | "document_uri" | "request_uri") =>
                {
                    flat.push('/');
                }
                Piece::Var(_) | Piece::Capture(_) => flat.push('h'),
            }
        }
        flat.starts_with("https://") || flat.starts_with("http://") || flat.starts_with('/')
    }
}

#[derive(Debug, Clone)]
pub struct ReturnTo {
    pub status: u16,
    pub text: Template,
    /// Тело ответа. Иначе `text` — значение заголовка Location.
    pub body: bool,
}

#[derive(Debug, Clone)]
pub struct HeaderAdd {
    pub name: String,
    pub value: Template,
    pub always: bool,
}

#[derive(Debug, Clone)]
pub enum Op {
    Set {
        name: String,
        value: Template,
    },
    Rewrite {
        pattern: regex::Regex,
        replacement: Template,
        flag: RewriteFlag,
        /// Литеральный `?` в конце replacement: старые аргументы не
        /// дописываются (nginx снимает этот `?` при разборе конфига).
        drop_args: bool,
        /// replacement начинается с `http://`, `https://` или `$scheme`:
        /// nginx сам превращает такой rewrite в 302 без флага.
        auto_redirect: bool,
    },
    Return(ReturnTo),
    Break,
    AddHeader(HeaderAdd),
    /// Внутренняя установка политики secure_link для серверной фазы rewrite;
    /// в конфиге не разбирается, добавляется при сборке Site.
    SetSecureLink(SecureLink),
    If {
        cond: Cond,
        body: Vec<Op>,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RewriteFlag {
    Last,
    Break,
    Redirect,
    Permanent,
}

#[derive(Debug, Clone)]
pub enum Cond {
    Eq {
        name: String,
        value: Template,
    },
    Ne {
        name: String,
        value: Template,
    },
    Re {
        name: String,
        pattern: regex::Regex,
        negate: bool,
    },
    /// Условие-истинность `if ($var)`: значение не пустое и не "0".
    Truthy {
        name: String,
    },
    /// Файловые проверки `-f/-d/-e/-x` и их отрицания `!-f/...`.
    File {
        op: FileTest,
        path: Template,
        negate: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileTest {
    File,
    Dir,
    Exists,
    Exec,
}

#[derive(Debug, Clone)]
pub struct Map {
    pub source: String,
    pub dest: String,
    pub default: Template,
    pub exact: Vec<(String, Template)>,
    pub regexes: Vec<MapRegex>,
}

#[derive(Debug, Clone)]
pub struct MapRegex {
    pub pattern: regex::Regex,
    pub value: Template,
}

#[derive(Debug, Clone)]
pub struct Geo {
    pub source: String,
    pub dest: String,
    pub default: Template,
    pub rules: Vec<(Net, Template)>,
}

#[derive(Debug, Clone)]
pub struct Split {
    pub key: Template,
    pub dest: String,
    pub arms: Vec<SplitArm>,
}

#[derive(Debug, Clone)]
pub struct SplitArm {
    /// Доля в сотых процента (50% = 5000). `None` — остаток.
    pub share: Option<u32>,
    pub value: Template,
}

#[derive(Clone, Default)]
pub struct HttpVars {
    pub maps: Vec<Map>,
    pub geos: Vec<Geo>,
    pub splits: Vec<Split>,
    pub geoip: GeoIp,
    pub otel: OtelExport,
}

impl std::fmt::Debug for HttpVars {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpVars")
            .field("maps", &self.maps.len())
            .field("geos", &self.geos.len())
            .field("splits", &self.splits.len())
            .field("geoip", &self.geoip)
            .field("otel", &self.otel)
            .finish()
    }
}

/// Локальные базы MaxMind. Адрес, которого нет в файле, даёт пустую строку.
#[derive(Clone, Default)]
pub struct GeoIp {
    country: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    city: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
}

impl std::fmt::Debug for GeoIp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GeoIp")
            .field("country", &self.country.is_some())
            .field("city", &self.city.is_some())
            .finish()
    }
}

impl GeoIp {
    pub(crate) fn install_country(&mut self, path: &std::path::Path) -> Result<(), ()> {
        self.country = Some(Arc::new(
            maxminddb::Reader::open_readfile(path).map_err(|_| ())?,
        ));
        Ok(())
    }

    pub(crate) fn install_city(&mut self, path: &std::path::Path) -> Result<(), ()> {
        self.city = Some(Arc::new(
            maxminddb::Reader::open_readfile(path).map_err(|_| ())?,
        ));
        Ok(())
    }

    fn country_code(&self, addr: &str) -> String {
        let Some(reader) = &self.country else {
            return String::new();
        };
        lookup_field(reader, addr, |row: CountryRow| {
            row.country.and_then(|item| item.iso_code)
        })
    }

    fn city_name(&self, addr: &str) -> String {
        let Some(reader) = &self.city else {
            return String::new();
        };
        lookup_field(reader, addr, |row: CityRow| {
            row.city
                .and_then(|item| item.names)
                .and_then(|names| names.en)
        })
    }
}

#[derive(Deserialize)]
struct CountryRow {
    #[serde(default)]
    country: Option<CountryIso>,
}

#[derive(Deserialize)]
struct CountryIso {
    #[serde(default)]
    iso_code: Option<String>,
}

#[derive(Deserialize)]
struct CityRow {
    #[serde(default)]
    city: Option<CityBody>,
}

#[derive(Deserialize)]
struct CityBody {
    #[serde(default)]
    names: Option<CityNames>,
}

#[derive(Deserialize)]
struct CityNames {
    #[serde(default)]
    en: Option<String>,
}

fn lookup_field<T, F>(reader: &maxminddb::Reader<Vec<u8>>, addr: &str, pick: F) -> String
where
    T: for<'de> Deserialize<'de>,
    F: FnOnce(T) -> Option<String>,
{
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return String::new();
    };
    let Ok(result) = reader.lookup(ip) else {
        return String::new();
    };
    match result.decode::<T>() {
        Ok(Some(row)) => pick(row).unwrap_or_default(),
        _ => String::new(),
    }
}

/// Куда отправить один span. Без endpoint сеть не открывается.
#[derive(Clone)]
pub struct OtelExport {
    pub service: String,
    pub resource: Vec<OtelAttr>,
    pub endpoint: Option<OtelUrl>,
}

impl Default for OtelExport {
    fn default() -> Self {
        Self {
            service: "nginr".to_string(),
            resource: Vec::new(),
            endpoint: None,
        }
    }
}

impl std::fmt::Debug for OtelExport {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OtelExport")
            .field("service", &self.service)
            .field("resource", &self.resource.len())
            .field("endpoint", &self.endpoint.is_some())
            .finish()
    }
}

/// Имя и значение атрибута. Значение — литерал или уже известная переменная.
#[derive(Clone, PartialEq, Eq)]
pub struct OtelAttr {
    pub name: String,
    pub value: Template,
}

/// Адрес сборщика. Схема только http или https, хост обязателен.
#[derive(Clone, PartialEq, Eq)]
pub struct OtelUrl {
    pub https: bool,
    pub host: String,
    pub port: u16,
    pub path: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Effect {
    Fallthrough,
    Break,
    Last,
    Redirect { status: u16 },
    Body { status: u16 },
    BadRequest,
}

#[derive(Default, Clone)]
pub struct Parts {
    pub uri: String,
    pub args: String,
    pub request_uri: String,
    pub host: String,
    pub remote_addr: String,
    pub scheme: String,
    pub method: String,
    pub server_name: String,
    pub content_length: String,
    /// Строка протокола для `$request`: `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`.
    pub protocol: String,
    pub remote_port: String,
    pub server_addr: String,
    pub server_port: String,
    pub https: bool,
    /// Шестнадцатеричная запись идентификатора запроса (`$request_id`).
    pub request_id: String,
    /// Оценка размера запроса: строка запроса + заголовки + Content-Length.
    pub request_length: u64,
}

/// Конфигурация FastCGI, из которой считаются `$fastcgi_script_name` и
/// `$fastcgi_path_info`. В nginx split идёт по `r->uri`, затем к имени
/// скрипта, оканчивающемуся на `/`, дописывается `fastcgi_index`.
#[derive(Clone, Debug)]
pub struct FastcgiPolicy {
    pub index: Option<String>,
    pub split: Option<regex::Regex>,
}

impl FastcgiPolicy {
    pub fn values(&self, uri: &str) -> (String, String) {
        let uri = if uri.is_empty() { "/" } else { uri };
        let (mut script, mut path) = (uri.to_string(), String::new());
        if let Some(pattern) = &self.split {
            if let Some(captures) = pattern.captures(uri) {
                script = captures
                    .get(1)
                    .map(|part| part.as_str().to_string())
                    .unwrap_or_default();
                path = captures
                    .get(2)
                    .map(|part| part.as_str().to_string())
                    .unwrap_or_default();
            }
        }
        if script.ends_with('/') {
            if let Some(index) = &self.index {
                script.push_str(index);
            }
        }
        (script, path)
    }
}

#[derive(Clone, Default)]
struct SecureValues {
    link: String,
    expires: String,
}

/// Итоговые величины запроса, известные только после формирования ответа и
/// фактической передачи тела (лог-фаза nginx).
#[derive(Clone, Default)]
pub struct AccessValues {
    pub status: u16,
    pub request_time: Duration,
    pub body_bytes_sent: u64,
    pub bytes_sent: u64,
    pub sent_headers: HeaderMap,
}

/// Всё, что нужно, чтобы отрисовать формат access-лога после завершения тела.
pub struct LogSnapshot {
    pub parts: Parts,
    pub headers: HeaderMap,
    pub sent_headers: HeaderMap,
    pub http_vars: Arc<HttpVars>,
    pub secure: Option<SecureLink>,
    pub fastcgi: Option<FastcgiPolicy>,
    /// `$upstream_cache_status` прокси-запроса, иначе пустая строка.
    pub upstream_cache_status: String,
    /// Значения, явно сохранённые `auth_request_set` (включая перекрытые
    /// последующим `set`). Другие `set`-переменные в лог не переносятся.
    pub auth_vars: HashMap<String, String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LogEscape {
    Default,
    Json,
    None,
}

pub struct Req<'a> {
    pub uri: String,
    pub args: String,
    pub request_uri: String,
    pub host: String,
    pub remote_addr: String,
    pub scheme: String,
    pub method: String,
    pub server_name: String,
    pub content_length: String,
    pub protocol: String,
    pub remote_port: String,
    pub server_addr: String,
    pub server_port: String,
    pub https: bool,
    pub request_id: String,
    pub request_length: u64,
    headers: HeaderMap,
    assigned: HashMap<String, String>,
    /// Только переменные, объявленные `auth_request_set` и уже получившие
    /// значение. Снимок этих пар переживает конец запроса для access_log.
    auth_captured: HashMap<String, String>,
    computed: HashMap<String, String>,
    stack: Vec<String>,
    captures: [String; 9],
    pub extra: Vec<HeaderAdd>,
    http: &'a HttpVars,
    secure: Option<SecureLink>,
    secure_cache: Option<SecureValues>,
    secure_evaluating: bool,
    fastcgi: Option<FastcgiPolicy>,
    pub redirect_location: String,
    pub body_text: String,
    /// Запрос уже был перенаправлен внутри сервера (`rewrite` с подменой URI:
    /// `last` или `break`, в том числе на уровне server/if). Это единственный
    /// источник маркера: он не читается из заголовков, query или пути и потому
    /// не может быть подделан клиентом. Только такой запрос (а также внутренние
    /// подзапросы auth_request/mirror, которые не создают `Req`) вправе попасть
    /// в location с `internal;`.
    pub internal_request: bool,
    /// Корень (root/alias) текущего location для `$document_root` и
    /// `$request_filename`. Меняется при внутреннем переходе.
    document_root: Option<(FileBase, LocationKind)>,
    access: Option<AccessValues>,
    /// `$upstream_http_*` отвечает auth-подзапроса; только у подзапроса.
    upstream_headers: Option<HeaderMap>,
    /// `$upstream_status` отвечает auth-подзапроса; только у подзапроса.
    upstream_status: Option<u16>,
}

impl<'a> Req<'a> {
    pub fn from_parts(parts: Parts, headers: HeaderMap, http: &'a HttpVars) -> Self {
        Self {
            uri: parts.uri,
            args: parts.args,
            request_uri: parts.request_uri,
            host: parts.host,
            remote_addr: parts.remote_addr,
            scheme: parts.scheme,
            method: parts.method,
            server_name: parts.server_name,
            content_length: parts.content_length,
            protocol: parts.protocol,
            remote_port: parts.remote_port,
            server_addr: parts.server_addr,
            server_port: parts.server_port,
            https: parts.https,
            request_id: parts.request_id,
            request_length: parts.request_length,
            headers,
            assigned: HashMap::new(),
            auth_captured: HashMap::new(),
            computed: HashMap::new(),
            stack: Vec::new(),
            captures: std::array::from_fn(|_| String::new()),
            extra: Vec::new(),
            http,
            secure: None,
            secure_cache: None,
            secure_evaluating: false,
            fastcgi: None,
            redirect_location: String::new(),
            body_text: String::new(),
            internal_request: false,
            document_root: None,
            access: None,
            upstream_headers: None,
            upstream_status: None,
        }
    }

    /// Подставить итоговые величины ответа/тела (лог-фаза).
    pub fn set_access(&mut self, access: AccessValues) {
        self.access = Some(access);
    }

    pub fn set_remote(&mut self, addr: String) {
        if self.remote_addr != addr {
            self.remote_addr = addr;
            self.computed.clear();
        }
    }

    pub fn bind(&mut self, name: &str, value: String) {
        self.assigned.insert(name.to_string(), value);
    }

    /// Явное сохранение `auth_request_set`: в отличие от обычного `bind`,
    /// фиксирует имя для снимка access_log. Повторное присваивание в том же
    /// запросе перекрывает прежнее значение, как запись в r->variables.
    pub(crate) fn bind_auth(&mut self, name: &str, value: String) {
        self.assigned.insert(name.to_string(), value.clone());
        self.auth_captured.insert(name.to_string(), value);
    }

    pub(crate) fn auth_values(&self) -> HashMap<String, String> {
        self.auth_captured.clone()
    }

    /// Вычислить `auth_request_set` по завершённому auth-подзапросу.
    ///
    /// В nginx complex value раскрывается с `ctx->subrequest`, при этом массив
    /// переменных общий с основным запросом. Поэтому подзапрос получает копию
    /// уже присвоенных переменных и собственные request/response-поля, а
    /// результаты по порядку записываются и в него, и в основной запрос.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_auth_sets(
        &mut self,
        sets: &[crate::access::AuthSet],
        uri: &str,
        headers: HeaderMap,
        sent_headers: &HeaderMap,
        status: u16,
        upstream: bool,
    ) -> Result<(), ()> {
        if sets.is_empty() {
            return Ok(());
        }
        let http = self.http;
        let mut sub = Req {
            uri: uri.to_string(),
            args: String::new(),
            request_uri: self.request_uri.clone(),
            host: self.host.clone(),
            remote_addr: self.remote_addr.clone(),
            scheme: self.scheme.clone(),
            method: self.method.clone(),
            server_name: self.server_name.clone(),
            content_length: String::new(),
            protocol: self.protocol.clone(),
            remote_port: self.remote_port.clone(),
            server_addr: self.server_addr.clone(),
            server_port: self.server_port.clone(),
            https: self.https,
            request_id: self.request_id.clone(),
            request_length: 0,
            headers,
            assigned: self.assigned.clone(),
            auth_captured: HashMap::new(),
            computed: self.computed.clone(),
            stack: Vec::new(),
            captures: std::array::from_fn(|_| String::new()),
            extra: Vec::new(),
            http,
            secure: None,
            secure_cache: None,
            secure_evaluating: false,
            fastcgi: None,
            redirect_location: String::new(),
            body_text: String::new(),
            internal_request: true,
            document_root: None,
            access: Some(AccessValues {
                status,
                sent_headers: sent_headers.clone(),
                ..AccessValues::default()
            }),
            upstream_headers: upstream.then(|| sent_headers.clone()),
            upstream_status: upstream.then_some(status),
        };
        for set in sets {
            let value = sub.expand(&set.value)?;
            sub.bind(&set.name, value.clone());
            self.bind_auth(&set.name, value);
        }
        Ok(())
    }

    /// Задать действующую пару `secure_link`/`secure_link_md5` локации.
    /// Смена политики (в том числе после rewrite) сбрасывает вычисленное.
    pub fn set_secure(&mut self, policy: Option<SecureLink>) {
        self.secure = policy;
        self.secure_cache = None;
    }

    /// Задать `fastcgi_index`/`fastcgi_split_path_info` текущей локации.
    pub fn set_fastcgi(&mut self, policy: Option<FastcgiPolicy>) {
        self.fastcgi = policy;
    }

    /// Задать действующий root/alias location. Вызывается перед rewrite-фазой
    /// каждого location (и server rewrite), чтобы `$document_root` и
    /// `$request_filename` следовали за внутренними переходами.
    pub fn set_document_root(&mut self, root: Option<(FileBase, LocationKind)>) {
        self.document_root = root;
    }

    pub fn get(&mut self, name: &str) -> String {
        if let Some(value) = self.assigned.get(name) {
            return value.clone();
        }
        if name == "secure_link" {
            self.ensure_secure();
            return self
                .secure_cache
                .as_ref()
                .map(|values| values.link.clone())
                .unwrap_or_default();
        }
        if name == "secure_link_expires" {
            self.ensure_secure();
            return self
                .secure_cache
                .as_ref()
                .map(|values| values.expires.clone())
                .unwrap_or_default();
        }
        if name == "fastcgi_script_name" || name == "fastcgi_path_info" {
            let Some(policy) = &self.fastcgi else {
                return String::new();
            };
            let (script, path) = policy.values(&self.uri);
            return if name == "fastcgi_script_name" {
                script
            } else {
                path
            };
        }
        if let Some(value) = self.computed.get(name) {
            return value.clone();
        }
        if self.stack.iter().any(|item| item == name) || self.stack.len() >= MAX_DEPTH {
            return String::new();
        }
        if let Some(index) = self.http.maps.iter().position(|item| item.dest == name) {
            self.stack.push(name.to_string());
            let value = self.eval_map(index);
            self.stack.pop();
            self.computed.insert(name.to_string(), value.clone());
            return value;
        }
        if let Some(index) = self.http.geos.iter().position(|item| item.dest == name) {
            self.stack.push(name.to_string());
            let value = self.eval_geo(index);
            self.stack.pop();
            self.computed.insert(name.to_string(), value.clone());
            return value;
        }
        if let Some(index) = self.http.splits.iter().position(|item| item.dest == name) {
            self.stack.push(name.to_string());
            let value = self.eval_split(index);
            self.stack.pop();
            self.computed.insert(name.to_string(), value.clone());
            return value;
        }
        self.builtin(name)
    }

    fn ensure_secure(&mut self) {
        if self.secure_cache.is_some() || self.secure_evaluating {
            return;
        }
        let Some(policy) = self.secure.clone() else {
            return;
        };
        self.secure_evaluating = true;
        let values = self.evaluate_secure(&policy);
        self.secure_evaluating = false;
        self.secure_cache = Some(values);
    }

    fn evaluate_secure(&mut self, policy: &SecureLink) -> SecureValues {
        let Ok(text) = self.expand(&policy.expires) else {
            return SecureValues::default();
        };
        let (hash_text, expires, expiry) = match text.split_once(',') {
            Some((hash, expires)) => {
                let Some(expiry) = parse_expiry(expires) else {
                    return SecureValues::default();
                };
                (hash, expires, Some(expiry))
            }
            None => (text.as_str(), "", None),
        };
        // nginx выставляет контекст срока до проверки хеша: выражение
        // secure_link_md5 (и add_header) видят исходную строку срока.
        self.secure_cache = Some(SecureValues {
            link: String::new(),
            expires: expires.to_string(),
        });
        let empty = || SecureValues {
            link: String::new(),
            expires: expires.to_string(),
        };
        if hash_text.len() > 24 {
            return empty();
        }
        let Some(hash) =
            crate::extra::base64url_decode(hash_text).filter(|bytes| bytes.len() == 16)
        else {
            return empty();
        };
        let Ok(source) = self.expand(&policy.md5) else {
            return empty();
        };
        let digest = crate::extra::md5_digest(source.as_bytes());
        if !constant_time_eq(&hash, &digest) {
            return empty();
        }
        let link = if expiry.is_some_and(|expiry| expiry < now_unix()) {
            "0"
        } else {
            "1"
        };
        SecureValues {
            link: link.to_string(),
            expires: expires.to_string(),
        }
    }

    fn builtin(&self, name: &str) -> String {
        if let Some(header) = name.strip_prefix("upstream_http_") {
            return self
                .upstream_headers
                .as_ref()
                .map(|headers| header_value(headers, header))
                .unwrap_or_default();
        }
        if name == "upstream_status" {
            return self
                .upstream_status
                .map(|status| status.to_string())
                .unwrap_or_default();
        }
        if let Some(arg) = name.strip_prefix("arg_") {
            return arg_value(&self.args, arg);
        }
        if let Some(header) = name.strip_prefix("http_") {
            return header_value(&self.headers, header);
        }
        if let Some(cookie) = name.strip_prefix("cookie_") {
            return cookie_value(&self.headers, cookie);
        }
        if let Some(header) = name.strip_prefix("sent_http_") {
            return self
                .access
                .as_ref()
                .map(|access| header_value(&access.sent_headers, header))
                .unwrap_or_default();
        }
        match name {
            "uri" | "document_uri" => self.uri.clone(),
            "request_uri" => self.request_uri.clone(),
            "args" => self.args.clone(),
            "host" => self.host.clone(),
            "remote_addr" | "binary_remote_addr" => self.remote_addr.clone(),
            "scheme" => self.scheme.clone(),
            "request_method" => self.method.clone(),
            "server_name" => self.server_name.clone(),
            "content_length" => self.content_length.clone(),
            "content_type" => header_value(&self.headers, "content-type"),
            "remote_port" => self.remote_port.clone(),
            "server_addr" => self.server_addr.clone(),
            "server_port" => self.server_port.clone(),
            "https" => {
                if self.https {
                    "on".to_string()
                } else {
                    String::new()
                }
            }
            "is_args" => {
                if self.args.is_empty() {
                    String::new()
                } else {
                    "?".to_string()
                }
            }
            "request_id" => self.request_id.clone(),
            "request" => format!("{} {} {}", self.method, self.request_uri, self.protocol),
            "request_length" => self.request_length.to_string(),
            "time_local" => log_time_local(),
            "remote_user" => remote_user(&self.headers),
            "status" => self
                .access
                .as_ref()
                .map(|access| access.status.to_string())
                .unwrap_or_default(),
            "request_time" => self
                .access
                .as_ref()
                .map(|access| format!("{:.3}", access.request_time.as_secs_f64()))
                .unwrap_or_default(),
            "body_bytes_sent" => self
                .access
                .as_ref()
                .map(|access| access.body_bytes_sent.to_string())
                .unwrap_or_default(),
            "bytes_sent" => self
                .access
                .as_ref()
                .map(|access| access.bytes_sent.to_string())
                .unwrap_or_default(),
            "geoip_country_code" => self.http.geoip.country_code(&self.remote_addr),
            "geoip_city" => self.http.geoip.city_name(&self.remote_addr),
            "document_root" => self
                .document_root
                .as_ref()
                .map(|(base, _)| base.path().to_string_lossy().into_owned())
                .unwrap_or_default(),
            "request_filename" => self
                .document_root
                .as_ref()
                .map(|(base, kind)| request_filename(base, kind, &self.uri))
                .unwrap_or_default(),
            _ => String::new(),
        }
    }

    /// Отрисовать строку `log_format`: литералы копируются как есть, значения
    /// переменных экранируются выбранным способом, пустое значение — `-`
    /// (так делает модуль log в nginx).
    pub fn expand_log(&mut self, template: &Template, escape: LogEscape) -> Result<String, ()> {
        let mut out = String::new();
        for piece in &template.pieces {
            let raw = match piece {
                Piece::Text(text) => {
                    if out.len().saturating_add(text.len()) > MAX_EXPAND {
                        return Err(());
                    }
                    out.push_str(text);
                    continue;
                }
                Piece::Var(name) => self.get(name),
                Piece::Capture(index) => self
                    .captures
                    .get(usize::from(*index) - 1)
                    .cloned()
                    .unwrap_or_default(),
            };
            let part = if raw.is_empty() {
                "-".to_string()
            } else {
                escape_log(&raw, escape)
            };
            if out.len().saturating_add(part.len()) > MAX_EXPAND {
                return Err(());
            }
            out.push_str(&part);
        }
        Ok(out)
    }

    fn eval_map(&mut self, index: usize) -> String {
        let map = self.http.maps[index].clone();
        let source = self.get(&map.source);
        if let Some((_, value)) = map.exact.iter().find(|(key, _)| key == &source) {
            return self.expand(value).unwrap_or_default();
        }
        let saved = self.captures.clone();
        for item in &map.regexes {
            if let Some(caps) = item.pattern.captures(&source) {
                write_captures(&mut self.captures, &caps);
                let value = self.expand(&item.value).unwrap_or_default();
                self.captures = saved;
                return value;
            }
        }
        self.captures = saved;
        self.expand(&map.default).unwrap_or_default()
    }

    fn eval_geo(&mut self, index: usize) -> String {
        let geo = self.http.geos[index].clone();
        let source = self.get(&geo.source);
        let Ok(ip) = source.parse::<IpAddr>() else {
            return self.expand(&geo.default).unwrap_or_default();
        };
        let mut best: Option<(u8, Template)> = None;
        for (net, value) in &geo.rules {
            if net.contains(ip) {
                let prefix = match net {
                    Net::V4 { prefix, .. } => *prefix,
                    Net::V6 { prefix, .. } => *prefix,
                };
                let replace = best
                    .as_ref()
                    .map(|(have, _)| prefix > *have)
                    .unwrap_or(true);
                if replace {
                    best = Some((prefix, value.clone()));
                }
            }
        }
        match best {
            Some((_, value)) => self.expand(&value).unwrap_or_default(),
            None => self.expand(&geo.default).unwrap_or_default(),
        }
    }

    fn eval_split(&mut self, index: usize) -> String {
        let split = self.http.splits[index].clone();
        let key = self.expand(&split.key).unwrap_or_default();
        let bucket = crc32(key.as_bytes()) % 10_000;
        let mut acc = 0u32;
        for arm in &split.arms {
            match arm.share {
                Some(share) => {
                    acc = acc.saturating_add(share);
                    if bucket < acc {
                        return self.expand(&arm.value).unwrap_or_default();
                    }
                }
                None => return self.expand(&arm.value).unwrap_or_default(),
            }
        }
        String::new()
    }

    pub fn expand(&mut self, template: &Template) -> Result<String, ()> {
        let mut out = String::new();
        for piece in &template.pieces {
            let part = match piece {
                Piece::Text(text) => text.clone(),
                Piece::Var(name) => self.get(name),
                Piece::Capture(index) => self
                    .captures
                    .get(usize::from(*index) - 1)
                    .cloned()
                    .unwrap_or_default(),
            };
            if out.len().saturating_add(part.len()) > MAX_EXPAND {
                return Err(());
            }
            out.push_str(&part);
        }
        Ok(out)
    }

    /// Безопасное для лога представление раскрытой замены rewrite: значения
    /// переменных, которые могут нести пользовательские секреты (args,
    /// заголовки, cookie, set/auth-переменные), заменяются заглушкой, а
    /// query-часть итогового значения отрезается.
    fn expand_for_log(&mut self, template: &Template) -> String {
        let mut raw = String::new();
        for piece in &template.pieces {
            let part = match piece {
                Piece::Text(text) => text.clone(),
                Piece::Capture(index) => self
                    .captures
                    .get(usize::from(*index) - 1)
                    .cloned()
                    .unwrap_or_default(),
                Piece::Var(name) if log_safe_var(name) => self.get(name),
                Piece::Var(_) => "<redacted>".to_string(),
            };
            if raw.len().saturating_add(part.len()) > MAX_EXPAND {
                break;
            }
            raw.push_str(&part);
        }
        sanitize_log_path(&raw)
    }
}

fn log_safe_var(name: &str) -> bool {
    matches!(
        name,
        "uri"
            | "document_uri"
            | "request_uri"
            | "scheme"
            | "host"
            | "request_method"
            | "server_name"
            | "server_port"
            | "is_args"
    )
}

/// Отрезать query-строку и экранировать управляющие символы, ограничив
/// длину. Используется диагностикой rewrite_log и сообщением о цикле.
pub fn sanitize_log_path(value: &str) -> String {
    const LIMIT: usize = 256;
    let path = value.split('?').next().unwrap_or("");
    let mut out = String::new();
    for ch in path.chars() {
        if out.len() >= LIMIT {
            out.push_str("...");
            break;
        }
        if ch.is_control() {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

fn strip_prefix_remainder<'a>(prefix: &str, uri: &'a str) -> &'a str {
    if uri.len() < prefix.len() || !uri.starts_with(prefix) {
        return "";
    }
    &uri[prefix.len()..]
}

/// `$request_filename`: root + uri целиком либо alias + остаток URI после
/// префикса location. Как и файловый runtime, не выпускает `..`/`:`, чтобы
/// URI с dot-segment не превращался в stat за пределами каталога.
fn request_filename(base: &FileBase, kind: &LocationKind, uri: &str) -> String {
    if uri.is_empty()
        || uri
            .split(['/', '\\'])
            .any(|part| part == ".." || part.contains(':') || part.contains('\0'))
    {
        return String::new();
    }
    let base_text = base.path().to_string_lossy();
    match base {
        FileBase::Root(_) => {
            let root = base_text.trim_end_matches(['/', '\\']);
            format!("{root}{uri}")
        }
        FileBase::Alias(_) => {
            let remainder = match kind {
                LocationKind::Exact(_) => "",
                LocationKind::Prefix { path, .. } => strip_prefix_remainder(path, uri),
                LocationKind::Regex { .. } => return String::new(),
            };
            format!("{base_text}{remainder}")
        }
    }
}

pub fn run_ops(ops: &[Op], req: &mut Req<'_>, rewrite_log: bool) -> Effect {
    for op in ops {
        match op {
            Op::SetSecureLink(policy) => req.set_secure(Some(policy.clone())),
            Op::Set { name, value } => {
                let Ok(text) = req.expand(value) else {
                    return Effect::BadRequest;
                };
                req.assigned.insert(name.clone(), text.clone());
                if let Some(slot) = req.auth_captured.get_mut(name) {
                    *slot = text;
                }
            }
            Op::Break => return Effect::Break,
            Op::AddHeader(header) => req.extra.push(header.clone()),
            Op::Return(target) => return finish_return(target, req),
            Op::If { cond, body } => {
                let holds = match cond_holds(cond, req) {
                    Ok(holds) => holds,
                    Err(()) => return Effect::BadRequest,
                };
                if holds {
                    let effect = run_ops(body, req, rewrite_log);
                    if effect != Effect::Fallthrough {
                        return effect;
                    }
                }
            }
            Op::Rewrite {
                pattern,
                replacement,
                flag,
                drop_args,
                auto_redirect,
            } => {
                let Some(caps) = pattern.captures(&req.uri) else {
                    if rewrite_log {
                        let pattern = sanitize_log_path(pattern.as_str());
                        let uri = sanitize_log_path(&req.uri);
                        tracing::debug!(
                            target: "rewrite",
                            "rewrite \"{pattern}\" does not match \"{uri}\""
                        );
                    }
                    clear_captures(&mut req.captures);
                    continue;
                };
                write_captures(&mut req.captures, &caps);
                let Ok(raw) = req.expand(replacement) else {
                    return Effect::BadRequest;
                };
                let redirect = *auto_redirect
                    || matches!(flag, RewriteFlag::Redirect | RewriteFlag::Permanent);
                if rewrite_log {
                    // В лог уходит только путь: query-строка исходного
                    // запроса отрезается, а значения не-безопасных
                    // переменных в цели заменяются заглушкой, чтобы не
                    // утекали токены/заголовки/параметры.
                    let from = sanitize_log_path(&req.uri);
                    let to = req.expand_for_log(replacement);
                    let kind = if redirect {
                        if *flag == RewriteFlag::Permanent {
                            "permanent"
                        } else {
                            "redirect"
                        }
                    } else if *flag == RewriteFlag::Break {
                        "break"
                    } else {
                        "last"
                    };
                    tracing::debug!(
                        target: "rewrite",
                        "rewrite \"{from}\" -> \"{to}\" ({kind})"
                    );
                }
                if redirect {
                    let status = if *flag == RewriteFlag::Permanent {
                        301
                    } else {
                        302
                    };
                    let Some(location) = redirect_target(&raw, &req.args, *drop_args) else {
                        return Effect::BadRequest;
                    };
                    return finish_redirect(status, &location, req);
                }
                let Ok((uri, args)) = accept_rewritten(&raw, &req.args, *drop_args) else {
                    return Effect::BadRequest;
                };
                req.uri = uri;
                req.args = args;
                // Как ngx_http_script_regex_end_code: любая подмена URI
                // (last или break) делает запрос внутренним. Маркер не
                // зависит от заголовков/метода и не может быть подделан.
                req.internal_request = true;
                return if *flag == RewriteFlag::Last {
                    Effect::Last
                } else {
                    Effect::Break
                };
            }
        }
    }
    Effect::Fallthrough
}

fn finish_return(target: &ReturnTo, req: &mut Req<'_>) -> Effect {
    let Ok(text) = req.expand(&target.text) else {
        return Effect::BadRequest;
    };
    if target.body {
        req.body_text = text;
        return Effect::Body {
            status: target.status,
        };
    }
    if target.text.mentions("host") && !host_token(&req.host) {
        return Effect::BadRequest;
    }
    finish_redirect(target.status, &text, req)
}

fn host_token(host: &str) -> bool {
    !host.is_empty()
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b':'))
}

fn finish_redirect(status: u16, location: &str, req: &mut Req<'_>) -> Effect {
    if location
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
        || hyper::header::HeaderValue::from_str(location).is_err()
    {
        return Effect::BadRequest;
    }
    req.redirect_location = location.to_string();
    Effect::Redirect { status }
}

fn cond_holds(cond: &Cond, req: &mut Req<'_>) -> Result<bool, ()> {
    Ok(match cond {
        Cond::Eq { name, value } => {
            let right = req.expand(value)?;
            req.get(name) == right
        }
        Cond::Ne { name, value } => {
            let right = req.expand(value)?;
            req.get(name) != right
        }
        Cond::Re {
            name,
            pattern,
            negate,
        } => {
            let value = req.get(name);
            let hit = if let Some(caps) = pattern.captures(&value) {
                // nginx сохраняет захваты успешного regex-условия; в теле
                // `if` они доступны как `$1..$9` (set/return/rewrite).
                write_captures(&mut req.captures, &caps);
                true
            } else {
                clear_captures(&mut req.captures);
                false
            };
            hit != *negate
        }
        Cond::Truthy { name } => {
            let value = req.get(name);
            !value.is_empty() && value != "0"
        }
        Cond::File { op, path, negate } => {
            let path = req.expand(path)?;
            file_test(*op, &path) != *negate
        }
    })
}

fn file_test(op: FileTest, path: &str) -> bool {
    if path.is_empty() || path.contains('\0') {
        return false;
    }
    match op {
        FileTest::File => std::fs::metadata(path)
            .map(|meta| meta.is_file())
            .unwrap_or(false),
        FileTest::Dir => std::fs::metadata(path)
            .map(|meta| meta.is_dir())
            .unwrap_or(false),
        // -e истинно и для висячей символической ссылки: nginx проверяет
        // is_file || is_dir || is_link.
        FileTest::Exists => {
            std::fs::metadata(path).is_ok() || std::fs::symlink_metadata(path).is_ok()
        }
        FileTest::Exec => std::fs::metadata(path)
            .map(|meta| is_executable(&meta, path))
            .unwrap_or(false),
    }
}

#[cfg(unix)]
fn is_executable(meta: &std::fs::Metadata, _path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    meta.permissions().mode() & 0o111 != 0
}

#[cfg(windows)]
fn is_executable(meta: &std::fs::Metadata, path: &str) -> bool {
    if !meta.is_file() {
        return false;
    }
    let extension = std::path::Path::new(path)
        .extension()
        .and_then(|ext| ext.to_str())
        .map(str::to_ascii_lowercase);
    matches!(extension.as_deref(), Some("exe" | "com" | "bat" | "cmd"))
}

#[cfg(not(any(unix, windows)))]
fn is_executable(meta: &std::fs::Metadata, _path: &str) -> bool {
    meta.is_file()
}

fn clear_captures(slots: &mut [String; 9]) {
    for slot in slots {
        slot.clear();
    }
}

fn write_captures(slots: &mut [String; 9], caps: &regex::Captures<'_>) {
    for (index, slot) in slots.iter_mut().enumerate() {
        *slot = caps
            .get(index + 1)
            .map(|item| item.as_str().to_string())
            .unwrap_or_default();
    }
}

pub fn accept_rewritten(
    raw: &str,
    old_args: &str,
    drop_args: bool,
) -> Result<(String, String), ()> {
    if raw.len() > MAX_URI || raw.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(());
    }
    let (path, args) = match raw.split_once('?') {
        Some((path, new_args)) => {
            let mut args = String::from(new_args);
            if !drop_args && !old_args.is_empty() {
                args.push('&');
                args.push_str(old_args);
            }
            (path, args)
        }
        None => (
            raw,
            if drop_args {
                String::new()
            } else {
                old_args.to_string()
            },
        ),
    };
    if path.is_empty() || !path.starts_with('/') || args.len() > MAX_URI {
        return Err(());
    }
    let decoded = percent_decode(path)?;
    if decoded.as_bytes().contains(&0) || !decoded.starts_with('/') || decoded.len() > MAX_URI {
        return Err(());
    }
    for comp in decoded.split(['/', '\\']) {
        if comp == ".." || comp.contains([':', '\0']) {
            return Err(());
        }
    }
    Ok((decoded, args.to_string()))
}

/// Location для `rewrite ... redirect|permanent` (и авто-redirect на
/// абсолютный URL). nginx не разбирает query у внешнего redirect: `?`
/// остаётся частью URL, а старые аргументы дописываются через `?` или `&`.
pub fn redirect_target(raw: &str, old_args: &str, drop_args: bool) -> Option<String> {
    if raw.len() > MAX_URI || raw.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return None;
    }
    let mut location = raw.to_string();
    if !drop_args && !old_args.is_empty() {
        location.push(if location.contains('?') { '&' } else { '?' });
        location.push_str(old_args);
    }
    if location.len() > MAX_URI {
        return None;
    }
    Some(location)
}

pub fn parse_template(
    raw: &str,
    allow_captures: bool,
    known: &HashSet<String>,
) -> Result<Template, String> {
    parse_template_mode(raw, allow_captures, known, false)
}

/// Шаблон значения `auth_request_set`. Дополнительно (и только здесь)
/// принимает runtime-переменные upstream, которые вычисляются по
/// auth-подзапросу. В остальных директивах они по-прежнему неизвестны.
pub fn parse_auth_template(raw: &str, known: &HashSet<String>) -> Result<Template, String> {
    parse_template_mode(raw, false, known, true)
}

fn parse_template_mode(
    raw: &str,
    allow_captures: bool,
    known: &HashSet<String>,
    allow_auth_runtime: bool,
) -> Result<Template, String> {
    let mut pieces = Vec::new();
    let mut rest = raw;
    let mut literal = String::new();
    while let Some(at) = rest.find('$') {
        literal.push_str(&rest[..at]);
        rest = &rest[at + 1..];
        if rest.starts_with('{') {
            let Some(end) = rest.find('}') else {
                return Err("ещё не принимается".into());
            };
            let name = &rest[1..end];
            push_name(
                &mut pieces,
                &mut literal,
                name,
                false,
                known,
                allow_auth_runtime,
            )?;
            rest = &rest[end + 1..];
            continue;
        }
        let end = rest
            .char_indices()
            .find(|(_, ch)| !name_char(*ch))
            .map(|(index, _)| index)
            .unwrap_or(rest.len());
        if end == 0 {
            return Err("ещё не принимается".into());
        }
        let name = &rest[..end];
        push_name(
            &mut pieces,
            &mut literal,
            name,
            allow_captures,
            known,
            allow_auth_runtime,
        )?;
        rest = &rest[end..];
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        pieces.push(Piece::Text(literal));
    }
    Ok(Template { pieces })
}

fn push_name(
    pieces: &mut Vec<Piece>,
    literal: &mut String,
    name: &str,
    allow_captures: bool,
    known: &HashSet<String>,
    allow_auth_runtime: bool,
) -> Result<(), String> {
    if !literal.is_empty() {
        pieces.push(Piece::Text(std::mem::take(literal)));
    }
    if allow_captures && name.len() == 1 && matches!(name.as_bytes()[0], b'1'..=b'9') {
        pieces.push(Piece::Capture(name.as_bytes()[0] - b'0'));
        return Ok(());
    }
    if !var_known(name, known) && !(allow_auth_runtime && is_auth_runtime_var(name)) {
        return Err(format!("${name}: ещё не принимается"));
    }
    pieces.push(Piece::Var(name.to_string()));
    Ok(())
}

fn is_auth_runtime_var(name: &str) -> bool {
    name == "upstream_status" || name.starts_with("upstream_http_")
}

pub fn var_known(name: &str, known: &HashSet<String>) -> bool {
    is_builtin(name) || known.contains(name)
}

pub fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        "uri"
            | "document_uri"
            | "request_uri"
            | "args"
            | "host"
            | "remote_addr"
            | "binary_remote_addr"
            | "scheme"
            | "request_method"
            | "server_name"
            | "content_length"
            | "content_type"
            | "remote_port"
            | "server_addr"
            | "server_port"
            | "https"
            | "is_args"
            | "request_id"
            | "request"
            | "request_length"
            | "time_local"
            | "remote_user"
            | "status"
            | "request_time"
            | "body_bytes_sent"
            | "bytes_sent"
            | "geoip_country_code"
            | "geoip_city"
            | "secure_link"
            | "secure_link_expires"
            | "fastcgi_script_name"
            | "fastcgi_path_info"
            | "upstream_cache_status"
            | "document_root"
            | "request_filename"
    ) || name.starts_with("arg_")
        || name.starts_with("http_")
        || name.starts_with("cookie_")
        || name.starts_with("sent_http_")
}

fn parse_expiry(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value: i64 = text.parse().ok()?;
    (value > 0).then_some(value)
}

/// Сравнение 16-байтовых MD5 без раннего выхода.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    std::hint::black_box(difference) == 0
}

fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn name_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ch == '_'
}

pub fn def_name(raw: &str) -> Option<String> {
    let name = raw.strip_prefix('$')?;
    let mut chars = name.chars();
    let first = chars.next()?;
    if !(first.is_ascii_alphabetic() || first == '_') {
        return None;
    }
    if chars.any(|ch| !name_char(ch)) || name.contains('$') {
        return None;
    }
    Some(name.to_string())
}

pub fn compile_pattern(pattern: &str, ignore_case: bool) -> Result<regex::Regex, String> {
    if pattern.is_empty() {
        return Err("пустое выражение".into());
    }
    if has_pcre_backref(pattern) {
        return Err(format!(
            "обратная ссылка PCRE не поддерживается ({pattern})"
        ));
    }
    regex::RegexBuilder::new(pattern)
        .case_insensitive(ignore_case)
        .size_limit(1 << 20)
        .dfa_size_limit(1 << 20)
        .build()
        .map_err(|err| format!("выражение не разобрано ({err})"))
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

pub fn parse_share(text: &str) -> Result<u32, ()> {
    let number = text.strip_suffix('%').ok_or(())?;
    if number.is_empty() || number.starts_with(['+', '-']) {
        return Err(());
    }
    let share = if let Some((whole, frac)) = number.split_once('.') {
        if frac.is_empty() || frac.len() > 2 || !frac.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(());
        }
        let whole: u32 = whole.parse().map_err(|_| ())?;
        let mut frac_n: u32 = frac.parse().map_err(|_| ())?;
        if frac.len() == 1 {
            frac_n *= 10;
        }
        whole
            .checked_mul(100)
            .ok_or(())?
            .checked_add(frac_n)
            .ok_or(())?
    } else {
        let whole: u32 = number.parse().map_err(|_| ())?;
        whole.checked_mul(100).ok_or(())?
    };
    if share > 10_000 {
        return Err(());
    }
    Ok(share)
}

fn percent_decode(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex(bytes[index + 1])?;
            let lo = hex(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

fn arg_value(args: &str, name: &str) -> String {
    for pair in args.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        if decode_query(key) == name {
            return decode_query(value);
        }
    }
    String::new()
}

fn decode_query(input: &str) -> String {
    let plus = input.replace('+', " ");
    percent_decode(&plus).unwrap_or(input.to_string())
}

fn header_value(headers: &HeaderMap, name: &str) -> String {
    let wanted = name.replace('_', "-");
    let mut out = String::new();
    for (key, value) in headers.iter() {
        if !key.as_str().eq_ignore_ascii_case(&wanted) {
            continue;
        }
        let Ok(text) = value.to_str() else {
            continue;
        };
        if !out.is_empty() {
            out.push_str(", ");
        }
        if out.len().saturating_add(text.len()) > MAX_EXPAND {
            break;
        }
        out.push_str(text);
    }
    out
}

/// Значение cookie с именем без учёта регистра. Просматриваются все заголовки
/// `Cookie` по порядку, побеждает первое совпадение (как в nginx). Значение не
/// декодируется и не раскавычивается.
fn cookie_value(headers: &HeaderMap, name: &str) -> String {
    if name.is_empty() {
        return String::new();
    }
    for value in headers.get_all("cookie").iter() {
        let Ok(text) = value.to_str() else {
            continue;
        };
        for pair in text.split(';') {
            let Some((key, val)) = pair.trim_start().split_once('=') else {
                continue;
            };
            if key.trim().eq_ignore_ascii_case(name) {
                return val.trim().to_string();
            }
        }
    }
    String::new()
}

fn log_time_local() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = usize::from(now.month() as u8).saturating_sub(1);
    let minutes = now.offset().whole_minutes();
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.unsigned_abs();
    format!(
        "{:02}/{}/{:04}:{:02}:{:02}:{:02} {}{:02}{:02}",
        now.day(),
        MONTHS.get(month).copied().unwrap_or("Jan"),
        now.year(),
        now.hour(),
        now.minute(),
        now.second(),
        sign,
        minutes / 60,
        minutes % 60,
    )
}

/// `$remote_user` — имя пользователя из `Authorization: Basic`.
fn remote_user(headers: &HeaderMap) -> String {
    let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok()) else {
        return String::new();
    };
    let Some((scheme, token)) = value.trim().split_once(' ') else {
        return String::new();
    };
    if !scheme.eq_ignore_ascii_case("basic") {
        return String::new();
    }
    let Some(decoded) = base64_decode(token.trim()) else {
        return String::new();
    };
    let Ok(text) = String::from_utf8(decoded) else {
        return String::new();
    };
    text.split_once(':')
        .map(|(user, _)| user.to_string())
        .unwrap_or_default()
}

fn base64_decode(text: &str) -> Option<Vec<u8>> {
    fn digit(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for (index, chunk) in bytes.chunks(4).enumerate() {
        let last = index + 1 == bytes.len() / 4;
        let a = digit(chunk[0])?;
        let b = digit(chunk[1])?;
        let c = if chunk[2] == b'=' {
            None
        } else {
            Some(digit(chunk[2])?)
        };
        let d = if chunk[3] == b'=' {
            None
        } else {
            Some(digit(chunk[3])?)
        };
        if (c.is_none() || d.is_none()) && !last {
            return None;
        }
        if c.is_none() && d.is_some() {
            return None;
        }
        out.push((a << 2) | (b >> 4));
        if let Some(c) = c {
            out.push((b << 4) | (c >> 2));
            if let Some(d) = d {
                out.push((c << 6) | d);
            }
        }
    }
    Some(out)
}

/// Экранирование значения переменной для `log_format`.
pub fn escape_log(value: &str, escape: LogEscape) -> String {
    match escape {
        LogEscape::None => value.to_string(),
        LogEscape::Default => {
            let mut out = String::with_capacity(value.len());
            for byte in value.bytes() {
                if byte == b'"' || byte == b'\\' {
                    out.push('\\');
                    out.push(char::from(byte));
                } else if !(0x20..0x7f).contains(&byte) {
                    out.push_str(&format!("\\x{byte:02X}"));
                } else {
                    out.push(char::from(byte));
                }
            }
            out
        }
        LogEscape::Json => {
            let mut out = String::with_capacity(value.len());
            for ch in value.chars() {
                match ch {
                    '"' => out.push_str("\\\""),
                    '\\' => out.push_str("\\\\"),
                    '\u{08}' => out.push_str("\\b"),
                    '\u{0c}' => out.push_str("\\f"),
                    '\n' => out.push_str("\\n"),
                    '\r' => out.push_str("\\r"),
                    '\t' => out.push_str("\\t"),
                    ch if (ch as u32) < 0x20 => {
                        out.push_str(&format!("\\u{:04x}", ch as u32));
                    }
                    ch => out.push(ch),
                }
            }
            out
        }
    }
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

#[cfg(test)]
mod tests {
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
        let err = parse_template("$hostname", false, &known()).unwrap_err();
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
             $body_bytes_sent $bytes_sent $request $time_local $remote_user",
            false,
            &known(),
        )
        .unwrap();
        assert!(template.mentions("status"));
        assert!(parse_template("$cookie_", false, &known()).is_ok());
        assert!(parse_template("$sent_http_", false, &known()).is_ok());
        // Неизвестные и нереализованные (upstream_*) по-прежнему ошибка.
        for raw in ["$hostname", "$upstream_addr", "$upstream_status"] {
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

    fn secure_req<'a>(
        http: &'a HttpVars,
        uri: &str,
        args: &str,
        policy: &str,
        md5: &str,
    ) -> Req<'a> {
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
}
