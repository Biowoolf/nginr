//! Устаревший TOML-формат конфигурации: типы `Raw*`, разбор и проверки.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use serde::Deserialize;

use super::model::{FileBase, Files, Http2, Http3, Location, LocationKind, Reply, Site, TryItem};
use super::{Config, ConfigError};

pub(super) const MAX_CONNECTIONS: u32 = 1_048_576;
pub(super) const MIN_HEADER_BYTES: u64 = 1024;
pub(super) const MAX_HEADER_BYTES: u64 = 1024 * 1024;
pub(super) const MAX_BODY_BYTES: u64 = 1024 * 1024 * 1024;
pub(super) const MIN_TIMEOUT_SECS: u64 = 1;
pub(super) const MAX_TIMEOUT_SECS: u64 = 600;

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
        let max_body_bytes = in_range("max_body_bytes", raw.max_body_bytes, 1, MAX_BODY_BYTES)?;
        Ok(Self {
            listen,
            max_connections: in_range("max_connections", raw.max_connections, 1, MAX_CONNECTIONS)?,
            worker_processes: 1,
            max_header_bytes: in_range(
                "max_header_bytes",
                raw.max_header_bytes,
                MIN_HEADER_BYTES,
                MAX_HEADER_BYTES,
            )?,
            max_body_bytes,
            max_response_body_bytes: max_body_bytes,
            header_timeout: timeout("read_timeout_secs", raw.read_timeout_secs)?,
            body_timeout: timeout("read_timeout_secs", raw.read_timeout_secs)?,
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
            proxy_protocol: false,
            listen_backlog: None,
            listen_ipv6only: None,
            listen_reuseport: false,
            listen_rcvbuf: None,
            listen_sndbuf: None,
            listen_so_keepalive: None,
            pid_file: None,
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

pub(super) struct FileArgs<'a> {
    root: &'a Option<String>,
    alias: &'a Option<String>,
    index: &'a Option<Vec<String>>,
    try_files: &'a Option<Vec<String>>,
    error_page: &'a Option<BTreeMap<String, String>>,
}

impl FileArgs<'_> {
    pub(super) fn any(&self) -> bool {
        self.root.is_some()
            || self.alias.is_some()
            || self.index.is_some()
            || self.try_files.is_some()
            || self.error_page.is_some()
    }
}

pub(super) fn file_args<'a>(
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
            reply: Arc::new(Reply::default()),
            access: crate::access::Access::default(),
            script: Vec::new(),
            rewrite_log: false,
            extra: crate::extra::Extra::default(),
        }],
        extra: crate::extra::Extra::default(),
        redirect: None,
        reply: Arc::new(Reply::default()),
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
                reply: Arc::new(Reply::default()),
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
            extra: crate::extra::Extra::default(),
            redirect: None,
            reply: Arc::new(Reply::default()),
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
        reply: Arc::new(Reply::default()),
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

pub(super) fn compile_regex(pattern: &str, ignore_case: bool) -> Result<regex::Regex, ConfigError> {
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

pub(super) fn normalize_names(names: &[String]) -> Result<Vec<String>, ConfigError> {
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

pub(super) fn check_location_path(path: &str) -> Result<String, ConfigError> {
    if !path.starts_with('/')
        || path.contains(['\\', '\0'])
        || path.split('/').any(|part| part == "..")
    {
        return Err(ConfigError::Invalid(format!("location: путь {path}")));
    }
    Ok(path.to_string())
}

pub(super) fn build_files(
    own: &FileArgs<'_>,
    inherited: Option<&Files>,
) -> Result<Files, ConfigError> {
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
            .unwrap_or_default(),
        Some(items) if items.is_empty() => {
            return Err(ConfigError::Invalid("try_files пуст".into()));
        }
        Some(items) => parse_try_items(items)?,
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
    // nginx allows an absolute URI as an index: it is used as a fallback
    // internal redirect (normally the last item in the list) and is not
    // looked up under the document root first.
    if name.starts_with('/') {
        if name.contains(['\\', '%', '\0', '?', ':'])
            || name.split('/').any(|part| part == "." || part == "..")
        {
            return Err(ConfigError::Invalid(format!(
                "index: абсолютный URI ({name})"
            )));
        }
        return Ok(());
    }
    if name.is_empty() || name == "." || name == ".." || name.contains(['/', '\\', '%', '\0', ':'])
    {
        return Err(ConfigError::Invalid(format!(
            "index: имя файла без каталога ({name})"
        )));
    }
    Ok(())
}

/// Разобрать аргументы `try_files`. Последний аргумент nginx никогда не
/// проверяет как файл: это `=код`, именованный location (`@name`, пока не
/// поддерживается) или URI внутреннего redirect (с необязательным `?query`).
fn parse_try_items(items: &[String]) -> Result<Vec<TryItem>, ConfigError> {
    if items.len() < 2 {
        return Err(ConfigError::Invalid(
            "try_files: нужны кандидаты и последний аргумент".into(),
        ));
    }
    let (candidates, last) = items.split_at(items.len() - 1);
    let mut out = Vec::with_capacity(items.len());
    for item in candidates {
        out.push(parse_try_candidate(item)?);
    }
    out.push(parse_try_last(&last[0])?);
    Ok(out)
}

fn parse_try_candidate(item: &str) -> Result<TryItem, ConfigError> {
    let (name, dir) = match item.strip_suffix('/') {
        Some(name) => (name, true),
        None => (item, false),
    };
    if name == "$uri" {
        return Ok(if dir { TryItem::UriDir } else { TryItem::Uri });
    }
    if !try_name_chars_ok(name) || name.contains('?') {
        return Err(ConfigError::Invalid(format!(
            "try_files: неподдерживаемый элемент {item}"
        )));
    }
    if !(name.starts_with('/') || name.starts_with('$')) {
        return Err(ConfigError::Invalid(format!(
            "try_files: неподдерживаемый элемент {item}"
        )));
    }
    if name.starts_with('/') && !safe_uri_path(name) {
        return Err(ConfigError::Invalid(format!(
            "try_files: неподдерживаемый элемент {item}"
        )));
    }
    Ok(if dir {
        TryItem::FileDir(name.to_string())
    } else {
        TryItem::File(name.to_string())
    })
}

fn parse_try_last(item: &str) -> Result<TryItem, ConfigError> {
    if let Some(code_text) = item.strip_prefix('=') {
        let code: u16 = code_text
            .parse()
            .map_err(|_| ConfigError::Invalid(format!("try_files: не код ответа ({item})")))?;
        if !(100..600).contains(&code) {
            return Err(ConfigError::Invalid(format!(
                "try_files: код {code} вне диапазона"
            )));
        }
        return Ok(TryItem::Status(code));
    }
    if item.starts_with('@') {
        return Err(ConfigError::Invalid(format!(
            "try_files: именованный location {item} не поддерживается"
        )));
    }
    let path = item.split('?').next().unwrap_or("");
    if path.is_empty()
        || !(path.starts_with('/') || path.starts_with('$'))
        || !try_name_chars_ok(item)
    {
        return Err(ConfigError::Invalid(format!(
            "try_files: неподдерживаемый элемент {item}"
        )));
    }
    // Без переменных путь должен быть уже нормализованным: никаких `..`,
    // `.` и процент-кодирования в конфигурации (как у error_page).
    if !path.contains('$') && !safe_try_path(path) {
        return Err(ConfigError::Invalid(format!(
            "try_files: неподдерживаемый элемент {item}"
        )));
    }
    Ok(TryItem::Fallback(item.to_string()))
}

/// Путь последнего аргумента try_files: в отличие от имени файла это URI,
/// поэтому `/` и повторные слеши допустимы; `..`, `.` и опасные символы — нет.
fn safe_try_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.contains(['\\', '%', '\0', ':'])
        && !path.split('/').any(|part| part == "." || part == "..")
}

fn try_name_chars_ok(name: &str) -> bool {
    !name.is_empty()
        && !name.contains(['\\', '%', '\0', ':'])
        && !name.split('/').any(|part| part == "." || part == "..")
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

pub(super) fn in_range<T>(name: &str, value: T, min: T, max: T) -> Result<T, ConfigError>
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
