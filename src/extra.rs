use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1;
use hyper::{header, Method, Request, StatusCode};
use hyper_util::rt::TokioIo;
use image::{DynamicImage, ImageDecoder, ImageEncoder};
use oxixml_infoset::{AtomicValue, Tree};
use oxixml_xslt::{Parameters, Stylesheet};
use ring::rand::{SecureRandom, SystemRandom};
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::trace;
use crate::vars::{self, OtelAttr, OtelUrl, Template};

/// Счётчики приёма. `active` — тот же атом, что читает `Server::active`.
pub struct Live {
    pub active: Arc<AtomicUsize>,
    pub accepts: AtomicU64,
    pub handled: AtomicU64,
    pub requests: AtomicU64,
    /// Монотонный идентификатор HTTP-запроса в пределах процесса.
    pub next_request_id: AtomicU64,
    pub responses_1xx: AtomicU64,
    pub responses_2xx: AtomicU64,
    pub responses_3xx: AtomicU64,
    pub responses_4xx: AtomicU64,
    pub responses_5xx: AtomicU64,
    pub responses_other: AtomicU64,
}

impl Live {
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            active: Arc::new(AtomicUsize::new(0)),
            accepts: AtomicU64::new(0),
            handled: AtomicU64::new(0),
            requests: AtomicU64::new(0),
            next_request_id: AtomicU64::new(0),
            responses_1xx: AtomicU64::new(0),
            responses_2xx: AtomicU64::new(0),
            responses_3xx: AtomicU64::new(0),
            responses_4xx: AtomicU64::new(0),
            responses_5xx: AtomicU64::new(0),
            responses_other: AtomicU64::new(0),
        })
    }

    /// Принятое соединение, которое сервер берёт в работу.
    pub fn accepted(&self) {
        self.accepts.fetch_add(1, Ordering::Relaxed);
        self.handled.fetch_add(1, Ordering::Relaxed);
    }

    /// Учитывает принятый HTTP-запрос и выдаёт его идентификатор для журнала.
    pub fn request(&self) -> u64 {
        self.requests.fetch_add(1, Ordering::Relaxed);
        self.next_request_id
            .fetch_add(1, Ordering::Relaxed)
            .wrapping_add(1)
    }

    /// Учитывает окончательный HTTP-статус, который сервер сформировал клиенту.
    pub fn response(&self, status: u16) {
        let counter = match status {
            100..=199 => &self.responses_1xx,
            200..=299 => &self.responses_2xx,
            300..=399 => &self.responses_3xx,
            400..=499 => &self.responses_4xx,
            500..=599 => &self.responses_5xx,
            _ => &self.responses_other,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IndexFormat {
    Html,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Referers {
    pub none: bool,
    pub blocked: bool,
    pub server_names: bool,
    pub exact: Vec<String>,
    pub suffix: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UseridMode {
    Off,
    On,
    Log,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UseridExpiry {
    Off,
    Max,
    Seconds(u64),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Userid {
    pub mode: UseridMode,
    pub name: String,
    pub path: String,
    pub domain: Option<String>,
    pub expires: UseridExpiry,
    pub service: Option<u64>,
}

impl Default for Userid {
    fn default() -> Self {
        Self {
            mode: UseridMode::Off,
            name: "uid".to_string(),
            path: "/".to_string(),
            domain: None,
            expires: UseridExpiry::Off,
            service: None,
        }
    }
}

/// Методы WebDAV, которые location явно перечислил. По умолчанию все выключены.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DavMethods {
    pub put: bool,
    pub delete: bool,
    pub mkcol: bool,
    pub copy: bool,
    pub relocate: bool,
    pub propfind: bool,
}

impl DavMethods {
    pub fn allows(self, method: &str) -> bool {
        match method {
            "PUT" => self.put,
            "DELETE" => self.delete,
            "MKCOL" => self.mkcol,
            "COPY" => self.copy,
            "MOVE" => self.relocate,
            "PROPFIND" => self.propfind,
            _ => false,
        }
    }

    pub fn allow_header(self) -> String {
        let mut parts = vec!["GET", "HEAD"];
        if self.put {
            parts.push("PUT");
        }
        if self.delete {
            parts.push("DELETE");
        }
        if self.mkcol {
            parts.push("MKCOL");
        }
        if self.copy {
            parts.push("COPY");
        }
        if self.relocate {
            parts.push("MOVE");
        }
        if self.propfind {
            parts.push("PROPFIND");
        }
        parts.join(", ")
    }
}

/// Что делать с телом картинки. По умолчанию фильтр выключен.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFilter {
    Off,
    Test,
    Size,
    Rotate(u16),
    Resize { width: u32, height: u32 },
    Crop { width: u32, height: u32 },
}

/// Параметр XSLT. Значение — литерал или уже известная переменная.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XsltParam {
    pub name: String,
    pub value: Template,
}

/// Современный `secure_link`/`secure_link_md5`. Оба выражения разворачиваются
/// на запросе; в nginx пара обязательна, иначе `$secure_link` пуст.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecureLink {
    /// Выражение вида `$arg_md5,$arg_expires`: хеш и необязательный срок.
    pub expires: Template,
    /// Выражение, из которого считается MD5.
    pub md5: Template,
}

#[derive(Clone, PartialEq, Eq)]
pub struct Extra {
    pub autoindex: bool,
    pub exact_size: bool,
    pub localtime: bool,
    pub format: IndexFormat,
    pub random_index: bool,
    pub stub_status: bool,
    pub referers: Option<Referers>,
    pub secure: Option<String>,
    pub secure_link: Option<SecureLink>,
    pub userid: Userid,
    pub dav: DavMethods,
    pub create_parents: bool,
    pub min_delete_depth: u32,
    pub flv: bool,
    pub mp4: bool,
    pub mp4_key_frame: bool,
    pub image: ImageFilter,
    pub jpeg_quality: u8,
    pub xslt: Option<PathBuf>,
    pub xslt_params: Vec<XsltParam>,
    pub xslt_types: Vec<String>,
    pub trace: Trace,
}

impl Default for Extra {
    fn default() -> Self {
        Self {
            autoindex: false,
            exact_size: true,
            localtime: false,
            format: IndexFormat::Html,
            random_index: false,
            stub_status: false,
            referers: None,
            secure: None,
            secure_link: None,
            userid: Userid::default(),
            dav: DavMethods::default(),
            create_parents: false,
            min_delete_depth: 0,
            flv: false,
            mp4: false,
            mp4_key_frame: false,
            image: ImageFilter::Off,
            jpeg_quality: 75,
            xslt: None,
            xslt_params: Vec::new(),
            xslt_types: vec!["text/xml".to_string()],
            trace: Trace::default(),
        }
    }
}

/// Один span на HTTP-запрос. По умолчанию выключен.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Trace {
    pub on: bool,
    pub name: Option<Template>,
    pub attrs: Vec<OtelAttr>,
}

impl std::fmt::Debug for Extra {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Extra")
            .field("autoindex", &self.autoindex)
            .field("exact_size", &self.exact_size)
            .field("localtime", &self.localtime)
            .field("format", &self.format)
            .field("random_index", &self.random_index)
            .field("stub_status", &self.stub_status)
            .field("referers", &self.referers)
            .field("secure", &self.secure.as_ref().map(|_| "скрыт"))
            .field("secure_link", &self.secure_link.as_ref().map(|_| "задан"))
            .field("userid", &self.userid)
            .field("dav", &self.dav)
            .field("create_parents", &self.create_parents)
            .field("min_delete_depth", &self.min_delete_depth)
            .field("flv", &self.flv)
            .field("mp4", &self.mp4)
            .field("mp4_key_frame", &self.mp4_key_frame)
            .field("image", &self.image)
            .field("jpeg_quality", &self.jpeg_quality)
            .field("xslt", &self.xslt.as_ref().map(|_| "задан"))
            .field("xslt_params", &self.xslt_params.len())
            .field("xslt_types", &self.xslt_types)
            .field("trace", &self.trace.on)
            .finish()
    }
}

pub struct Listed {
    pub content_type: &'static str,
    pub body: String,
}

/// Нет совпадения — файл читать нельзя.
pub fn referer_blocked(extra: &Extra, referer: Option<&str>, host: Option<&str>) -> bool {
    let Some(rules) = &extra.referers else {
        return false;
    };
    !referer_allows(rules, referer, host)
}

fn referer_allows(rules: &Referers, referer: Option<&str>, host: Option<&str>) -> bool {
    let Some(raw) = referer else {
        return rules.none;
    };
    let Some(seen) = referer_host(raw) else {
        return rules.blocked;
    };
    if rules.server_names {
        if let Some(host) = host {
            if host.eq_ignore_ascii_case(&seen) {
                return true;
            }
        }
    }
    if rules.exact.iter().any(|item| item == &seen) {
        return true;
    }
    rules.suffix.iter().any(|suffix| host_suffix(&seen, suffix))
}

fn host_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn referer_host(raw: &str) -> Option<String> {
    let (scheme, after) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let hostport = after.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(hostport);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        hostport
            .split_once(':')
            .map(|(host, _)| host)
            .unwrap_or(hostport)
    };
    let host = host.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}

/// URI `/<base64url-md5>/<path>`. Путь в сумме — с ведущим слэшем, затем секрет.
pub fn unlock_uri(uri: &str, secret: &str) -> Result<String, ()> {
    let rest = uri.strip_prefix('/').ok_or(())?;
    let (hash, tail) = rest.split_once('/').ok_or(())?;
    if hash.is_empty() || tail.contains('\0') {
        return Err(());
    }
    let path = format!("/{tail}");
    if hash != link_token(&path, secret) {
        return Err(());
    }
    Ok(path)
}

pub(crate) fn link_token(path: &str, secret: &str) -> String {
    use md5::{Digest, Md5};
    // secure_link в nginx определён как MD5, это не хранение пароля.
    let mut hasher = Md5::new(); // nosemgrep: rust.lang.security.insecure-hashes.insecure-hashes
    hasher.update(path.as_bytes());
    hasher.update(secret.as_bytes());
    let digest = hasher.finalize();
    base64url(digest.as_slice())
}

pub(crate) fn md5_digest(data: &[u8]) -> [u8; 16] {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new(); // nosemgrep: rust.lang.security.insecure-hashes.insecure-hashes
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(digest.as_slice());
    out
}

/// MD5 в base64url без дополнения — формат `secure_link`.
#[cfg(test)]
pub(crate) fn md5_base64url(data: &[u8]) -> String {
    base64url(&md5_digest(data))
}

/// Строгий base64url: только `A-Z a-z 0-9 - _` и необязательный `=` в конце.
pub(crate) fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut end = bytes.len();
    let mut padding = 0usize;
    while end > 0 && bytes[end - 1] == b'=' {
        end -= 1;
        padding += 1;
    }
    if padding > 2 || bytes[..end].contains(&b'=') || end % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(end * 3 / 4);
    let mut buffer = 0u32;
    let mut bits = 0u32;
    for &byte in &bytes[..end] {
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        buffer = (buffer << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from((buffer >> bits) & 0xff).ok()?);
        }
        buffer &= (1 << bits) - 1;
    }
    Some(out)
}

pub(crate) fn base64url(data: &[u8]) -> String {
    const TAB: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= data.len() {
        let n =
            ((data[index] as u32) << 16) | ((data[index + 1] as u32) << 8) | data[index + 2] as u32;
        out.push(TAB[((n >> 18) & 63) as usize] as char);
        out.push(TAB[((n >> 12) & 63) as usize] as char);
        out.push(TAB[((n >> 6) & 63) as usize] as char);
        out.push(TAB[(n & 63) as usize] as char);
        index += 3;
    }
    if index < data.len() {
        let left = data.len() - index;
        let mut n = (data[index] as u32) << 16;
        if left == 2 {
            n |= (data[index + 1] as u32) << 8;
        }
        out.push(TAB[((n >> 18) & 63) as usize] as char);
        out.push(TAB[((n >> 12) & 63) as usize] as char);
        if left == 2 {
            out.push(TAB[((n >> 6) & 63) as usize] as char);
        }
    }
    out
}

pub fn stub_body(live: &Live) -> String {
    let active = live.active.load(Ordering::SeqCst);
    let accepts = live.accepts.load(Ordering::Relaxed);
    let handled = live.handled.load(Ordering::Relaxed);
    let requests = live.requests.load(Ordering::Relaxed);
    format!(
        "Active connections: {active} \nserver accepts handled requests\n {accepts} {handled} {requests} \nReading: 0 Writing: 0 Waiting: 0 \n"
    )
}

/// Один обычный файл каталога. Пустой каталог — 403. Путь наружу не берётся.
pub async fn random_regular(base: &Path, dir: &Path) -> Result<PathBuf, StatusCode> {
    let base = tokio::fs::canonicalize(base)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let dir = tokio::fs::canonicalize(dir)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if !dir.starts_with(&base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let mut files = Vec::new();
    while let Some(entry) = rd.next_entry().await.map_err(|_| StatusCode::FORBIDDEN)? {
        let raw_name = entry.file_name();
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        if name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            continue;
        }
        let Ok(real) = tokio::fs::canonicalize(entry.path()).await else {
            continue;
        };
        if real.starts_with(&base) && real.is_file() {
            files.push(real);
        }
    }
    if files.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let index = pick(files.len());
    Ok(files.swap_remove(index))
}

fn pick(len: usize) -> usize {
    if len <= 1 {
        return 0;
    }
    let mut buf = [0u8; 8];
    if SystemRandom::new().fill(&mut buf).is_err() {
        return 0;
    }
    (u64::from_le_bytes(buf) % len as u64) as usize
}

pub async fn autoindex(
    base: &Path,
    dir: &Path,
    uri: &str,
    spec: &Extra,
) -> Result<Listed, StatusCode> {
    let base = tokio::fs::canonicalize(base)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let dir = tokio::fs::canonicalize(dir)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    if !dir.starts_with(&base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut rd = tokio::fs::read_dir(&dir)
        .await
        .map_err(|_| StatusCode::FORBIDDEN)?;
    let mut rows = Vec::new();
    while let Some(entry) = rd.next_entry().await.map_err(|_| StatusCode::FORBIDDEN)? {
        let raw_name = entry.file_name();
        let Some(name) = raw_name.to_str() else {
            continue;
        };
        if name == "." || name == ".." || name.contains(['/', '\\', '\0']) {
            continue;
        }
        let Ok(meta) = entry.metadata().await else {
            continue;
        };
        let real = tokio::fs::canonicalize(entry.path()).await.ok();
        let outside = real.as_ref().is_some_and(|path| !path.starts_with(&base));
        rows.push(Row {
            name: name.to_string(),
            dir: meta.is_dir(),
            len: meta.len(),
            modified: meta.modified().ok(),
            outside,
        });
    }
    rows.sort_by(|left, right| left.name.cmp(&right.name));
    let at_root = dir == base;
    let shown = if uri.is_empty() { "/" } else { uri };
    if spec.format == IndexFormat::Json {
        let names: Vec<&str> = rows.iter().map(|row| row.name.as_str()).collect();
        let body = serde_json::to_string(&names).unwrap_or_else(|_| "[]".to_string());
        return Ok(Listed {
            content_type: "application/json",
            body,
        });
    }
    Ok(Listed {
        content_type: "text/html; charset=utf-8",
        body: html_index(shown, &rows, spec, at_root),
    })
}

struct Row {
    name: String,
    dir: bool,
    len: u64,
    modified: Option<SystemTime>,
    outside: bool,
}

fn html_index(uri: &str, rows: &[Row], spec: &Extra, at_root: bool) -> String {
    let title = escape(uri);
    let mut out = String::new();
    out.push_str("<html>\n<head><title>Index of ");
    out.push_str(&title);
    out.push_str("</title></head>\n<body>\n<h1>Index of ");
    out.push_str(&title);
    out.push_str("</h1><hr><pre>\n");
    if !at_root {
        out.push_str("<a href=\"../\">../</a>\n");
    }
    for row in rows {
        push_row(&mut out, row, spec);
    }
    out.push_str("</pre><hr></body>\n</html>\n");
    out
}

fn push_row(out: &mut String, row: &Row, spec: &Extra) {
    let label = if row.dir {
        format!("{}/", row.name)
    } else {
        row.name.clone()
    };
    let safe = href_name(&row.name);
    if let Some(href) = safe.filter(|_| !row.outside) {
        let href = if row.dir { format!("{href}/") } else { href };
        out.push_str("<a href=\"");
        out.push_str(&escape(&href));
        out.push_str("\">");
        out.push_str(&escape(&label));
        out.push_str("</a>");
    } else {
        out.push_str(&escape(&label));
    }
    out.push(' ');
    out.push_str(&stamp(row.modified, spec.localtime));
    out.push(' ');
    if row.dir {
        out.push('-');
    } else if spec.exact_size {
        out.push_str(&row.len.to_string());
    } else {
        out.push_str(&human_size(row.len));
    }
    out.push('\n');
}

fn href_name(name: &str) -> Option<String> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains("..")
        || name.contains(['/', '\\', ':', '\0'])
    {
        return None;
    }
    let mut out = String::new();
    for byte in name.bytes() {
        match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                out.push(byte as char);
            }
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    Some(out)
}

fn human_size(len: u64) -> String {
    const K: u64 = 1024;
    const M: u64 = 1024 * 1024;
    const G: u64 = 1024 * 1024 * 1024;
    if len < K {
        len.to_string()
    } else if len < M {
        format!("{}K", len.div_ceil(K))
    } else if len < G {
        format!("{}M", len.div_ceil(M))
    } else {
        format!("{}G", len.div_ceil(G))
    }
}

fn stamp(modified: Option<SystemTime>, local: bool) -> String {
    let Some(modified) = modified else {
        return "-".to_string();
    };
    let secs = modified
        .duration_since(UNIX_EPOCH)
        .map(|dur| dur.as_secs() as i64)
        .unwrap_or(0);
    let utc =
        time::OffsetDateTime::from_unix_timestamp(secs).unwrap_or(time::OffsetDateTime::UNIX_EPOCH);
    let shown = if local {
        time::UtcOffset::local_offset_at(utc)
            .map(|offset| utc.to_offset(offset))
            .unwrap_or(utc)
    } else {
        utc
    };
    const MONTHS: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let month = MONTHS[usize::from(u8::from(shown.month()) - 1)];
    format!(
        "{:02}-{month}-{} {:02}:{:02}",
        shown.day(),
        shown.year(),
        shown.hour(),
        shown.minute()
    )
}

fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

/// `None` — куку не ставить: выключено, режим log или она уже пришла.
pub fn userid_cookie(userid: &Userid, https: bool, cookie_header: Option<&str>) -> Option<String> {
    if userid.mode != UseridMode::On {
        return None;
    }
    if cookie_has(cookie_header, &userid.name) {
        return None;
    }
    let mut bytes = [0u8; 16];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        return None;
    }
    let value = base64url(&bytes);
    let mut cookie = format!("{}={}; Path={}; HttpOnly", userid.name, value, userid.path);
    if let Some(domain) = &userid.domain {
        cookie.push_str("; Domain=");
        cookie.push_str(domain);
    }
    match userid.expires {
        UseridExpiry::Off => {}
        UseridExpiry::Max => {
            cookie.push_str("; Expires=Thu, 31 Dec 2037 23:55:55 GMT");
        }
        UseridExpiry::Seconds(seconds) => {
            cookie.push_str("; Max-Age=");
            cookie.push_str(&seconds.to_string());
        }
    }
    if https {
        cookie.push_str("; Secure");
    }
    Some(cookie)
}

fn cookie_has(header: Option<&str>, name: &str) -> bool {
    let Some(header) = header else {
        return false;
    };
    header.split(';').any(|part| {
        let (key, _) = part.trim().split_once('=').unwrap_or((part.trim(), ""));
        key == name
    })
}

/// 13 байт: заголовок FLV и нулевой previous-tag size.
pub const FLV_PREFIX: [u8; 13] = *b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00";

/// Дальше этого окна атом `moov` не ищем и файл не читаем.
pub const MP4_SCAN: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mp4Fail {
    Query,
    Past,
    File,
}

pub fn query_start(query: &str) -> Option<&str> {
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == "start").then_some(value)
    })
}

pub fn parse_byte_offset(text: &str) -> Result<u64, ()> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    text.parse().map_err(|_| ())
}

#[derive(Clone, Copy)]
struct Seconds {
    whole: u64,
    frac: u64,
    scale: u64,
}

pub fn valid_seconds(text: &str) -> bool {
    parse_seconds(text).is_ok()
}

fn parse_seconds(text: &str) -> Result<Seconds, ()> {
    if text.is_empty() || text.len() > 24 {
        return Err(());
    }
    let mut pieces = text.split('.');
    let whole = pieces.next().unwrap_or("");
    let frac = pieces.next().unwrap_or("0");
    if pieces.next().is_some() || whole.is_empty() || frac.is_empty() {
        return Err(());
    }
    if !whole.bytes().all(|byte| byte.is_ascii_digit())
        || !frac.bytes().all(|byte| byte.is_ascii_digit())
    {
        return Err(());
    }
    if whole.len() > 9 || frac.len() > 6 {
        return Err(());
    }
    let scale = 10u64
        .checked_pow(u32::try_from(frac.len()).map_err(|_| ())?)
        .ok_or(())?;
    Ok(Seconds {
        whole: whole.parse().map_err(|_| ())?,
        frac: frac.parse().map_err(|_| ())?,
        scale,
    })
}

impl Seconds {
    fn ticks(self, timescale: u32) -> Result<u64, ()> {
        let scale = u128::from(self.scale);
        let step = u128::from(timescale);
        let whole = u128::from(self.whole).checked_mul(step).ok_or(())?;
        let frac = u128::from(self.frac).checked_mul(step).ok_or(())? / scale;
        u64::try_from(whole.checked_add(frac).ok_or(())?).map_err(|_| ())
    }
}

/// Смещение медиабайтов. `head` — не больше [`MP4_SCAN`] от начала файла.
pub fn mp4_offset(head: &[u8], entire: bool, start: &str, key_frame: bool) -> Result<u64, Mp4Fail> {
    let seconds = parse_seconds(start).map_err(|_| Mp4Fail::Query)?;
    let window = &head[..head.len().min(MP4_SCAN as usize)];
    let moov = find_moov(window, entire).map_err(|_| Mp4Fail::File)?;
    let mut tracks = Vec::new();
    walk_moov(moov, &mut tracks).map_err(|_| Mp4Fail::File)?;
    let track = pick_track(&tracks).ok_or(Mp4Fail::File)?;
    let ticks = seconds.ticks(track.timescale).map_err(|_| Mp4Fail::File)?;
    if track.duration > 0 && ticks >= track.duration {
        return Err(Mp4Fail::Past);
    }
    let mut sample = sample_at(&track.stts, ticks)?;
    if key_frame && !track.stss.is_empty() {
        sample = previous_sync(&track.stss, sample);
    }
    sample_offset(track, sample).map_err(|_| Mp4Fail::File)
}

pub fn propfind_depth(value: Option<&str>) -> Option<u8> {
    match value.map(str::trim) {
        Some("0") => Some(0),
        Some("1") => Some(1),
        _ => None,
    }
}

/// Абсолютный URL этого хоста или абсолютный путь. `..` и чужой хост — ошибка.
pub fn destination_path(raw: &str, host: Option<&str>) -> Result<String, ()> {
    let raw = raw.trim();
    if raw.is_empty() || raw.as_bytes().contains(&0) {
        return Err(());
    }
    let path = if let Some(rest) = raw
        .strip_prefix("http://")
        .or_else(|| raw.strip_prefix("https://"))
    {
        let slash = rest.find('/').ok_or(())?;
        let dest_host = &rest[..slash];
        if dest_host.is_empty() || dest_host.contains('@') || dest_host.contains('\\') {
            return Err(());
        }
        let want = host.ok_or(())?;
        if !host_eq(dest_host, want) {
            return Err(());
        }
        let path = &rest[slash..];
        path.split(['?', '#']).next().unwrap_or(path)
    } else if raw.starts_with('/') && !raw.starts_with("//") {
        raw.split(['?', '#']).next().unwrap_or(raw)
    } else {
        return Err(());
    };
    let decoded = percent_decode_path(path)?;
    if !decoded.starts_with('/') || decoded.as_bytes().contains(&0) {
        return Err(());
    }
    for seg in decoded.split(['/', '\\']) {
        if seg == ".." || seg.contains(':') {
            return Err(());
        }
    }
    Ok(decoded)
}

/// Временный файл в каталоге назначения. Пока `commit` не прошёл, назначение не тронуто.
pub struct PendingPut {
    temp: PathBuf,
    dest: PathBuf,
    fresh: bool,
    done: bool,
}

impl PendingPut {
    pub fn temp_path(&self) -> &Path {
        &self.temp
    }

    pub async fn commit(mut self) -> Result<bool, StatusCode> {
        replace_file(&self.temp, &self.dest).await?;
        self.done = true;
        Ok(self.fresh)
    }
}

impl Drop for PendingPut {
    fn drop(&mut self) {
        if !self.done {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

pub async fn begin_put(
    root: &Path,
    relative: &str,
    create_parents: bool,
) -> Result<PendingPut, StatusCode> {
    let base = canonical_root(root).await?;
    let spot = walk(&base, relative, create_parents).await?;
    if let Ok(meta) = tokio::fs::symlink_metadata(&spot.full).await {
        if meta.is_dir() {
            return Err(StatusCode::CONFLICT);
        }
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    let temp = temp_path(&spot.parent);
    tokio::fs::File::create(&temp)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(PendingPut {
        temp,
        dest: spot.full,
        fresh,
        done: false,
    })
}

pub async fn delete_jailed(root: &Path, relative: &str, min_depth: u32) -> Result<(), StatusCode> {
    let base = canonical_root(root).await?;
    let parts = segments(relative).map_err(|_| StatusCode::BAD_REQUEST)?;
    if parts.is_empty() {
        return Err(StatusCode::FORBIDDEN);
    }
    let src = real_inside(&base, &parts).await?;
    if src.dir {
        let depth = u32::try_from(parts.len()).unwrap_or(u32::MAX);
        if depth <= min_depth {
            return Err(StatusCode::FORBIDDEN);
        }
        return match tokio::fs::remove_dir(&src.real).await {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == ErrorKind::DirectoryNotEmpty => Err(StatusCode::CONFLICT),
            Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
        };
    }
    tokio::fs::remove_file(&src.real)
        .await
        .map(|_| ())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

pub async fn mkcol_jailed(root: &Path, relative: &str) -> Result<(), StatusCode> {
    let base = canonical_root(root).await?;
    let spot = walk(&base, relative, false).await?;
    if tokio::fs::symlink_metadata(&spot.full).await.is_ok() {
        return Err(StatusCode::METHOD_NOT_ALLOWED);
    }
    tokio::fs::create_dir(&spot.full)
        .await
        .map_err(|_| StatusCode::CONFLICT)?;
    let real = tokio::fs::canonicalize(&spot.full)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    if !real.starts_with(&base) {
        return Err(StatusCode::BAD_REQUEST);
    }
    Ok(())
}

pub async fn copy_jailed(root: &Path, from_rel: &str, dest_rel: &str) -> Result<bool, StatusCode> {
    let base = canonical_root(root).await?;
    let from_parts = segments(from_rel).map_err(|_| StatusCode::BAD_REQUEST)?;
    let src = real_inside(&base, &from_parts).await?;
    if src.dir {
        return Err(StatusCode::FORBIDDEN);
    }
    let spot = walk(&base, dest_rel, false).await?;
    if same_place(&src.real, &spot.full).await {
        return Ok(false);
    }
    if path_is_dir(&spot.full).await? {
        return Err(StatusCode::CONFLICT);
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    stream_copy(&src.real, &spot.parent, &spot.full).await?;
    Ok(fresh)
}

pub async fn move_jailed(root: &Path, from_rel: &str, dest_rel: &str) -> Result<bool, StatusCode> {
    let base = canonical_root(root).await?;
    let from_parts = segments(from_rel).map_err(|_| StatusCode::BAD_REQUEST)?;
    let src = real_inside(&base, &from_parts).await?;
    let spot = walk(&base, dest_rel, false).await?;
    if same_place(&src.real, &spot.full).await {
        return Ok(false);
    }
    if src.dir {
        if tokio::fs::symlink_metadata(&spot.full).await.is_ok() {
            return Err(StatusCode::CONFLICT);
        }
        tokio::fs::rename(&src.real, &spot.full)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        return Ok(true);
    }
    if path_is_dir(&spot.full).await? {
        return Err(StatusCode::CONFLICT);
    }
    let fresh = tokio::fs::symlink_metadata(&spot.full).await.is_err();
    if fresh && tokio::fs::rename(&src.real, &spot.full).await.is_ok() {
        return Ok(true);
    }
    stream_copy(&src.real, &spot.parent, &spot.full).await?;
    if !same_place(&src.real, &spot.full).await {
        tokio::fs::remove_file(&src.real)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    Ok(fresh)
}

pub async fn propfind_xml(root: &Path, relative: &str, depth: u8) -> Result<String, StatusCode> {
    if depth > 1 {
        return Err(StatusCode::FORBIDDEN);
    }
    let base = canonical_root(root).await?;
    let parts = segments(relative).map_err(|_| StatusCode::BAD_REQUEST)?;
    let src = real_inside(&base, &parts).await?;
    let leaf = if parts.is_empty() {
        String::new()
    } else {
        src.real
            .file_name()
            .and_then(|name| name.to_str())
            .filter(|name| *name != "." && *name != ".." && !name.contains(['/', '\\', ':', '\0']))
            .unwrap_or("")
            .to_string()
    };
    let mut rows = vec![PropRow {
        href: if parts.is_empty() {
            "/".to_string()
        } else {
            encode_href(&parts, &leaf)
        },
        name: if leaf.is_empty() {
            "/".to_string()
        } else {
            leaf
        },
        size: if src.dir { 0 } else { src.len },
    }];
    if depth == 1 && src.dir {
        let mut dir = tokio::fs::read_dir(&src.real)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        while rows.len() < 1024 {
            let Some(entry) = dir
                .next_entry()
                .await
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
            else {
                break;
            };
            let Some(name) = entry.file_name().to_str().map(str::to_string) else {
                continue;
            };
            if name == "." || name == ".." || name.contains(['/', '\\', ':', '\0']) {
                continue;
            }
            let child = src.real.join(&name);
            let Ok(meta) = tokio::fs::symlink_metadata(&child).await else {
                continue;
            };
            let size = if meta.file_type().is_file() {
                meta.len()
            } else {
                0
            };
            rows.push(PropRow {
                href: encode_href(&parts, &name),
                name,
                size,
            });
        }
    }
    Ok(render_propfind(&rows))
}

struct PropRow {
    href: String,
    name: String,
    size: u64,
}

fn render_propfind(rows: &[PropRow]) -> String {
    let mut out = String::from(
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<D:multistatus xmlns:D=\"DAV:\">\n",
    );
    for row in rows {
        out.push_str("<D:response><D:href>");
        out.push_str(&xml_escape(&row.href));
        out.push_str("</D:href><D:propstat><D:prop><D:displayname>");
        out.push_str(&xml_escape(&row.name));
        out.push_str("</D:displayname><D:getcontentlength>");
        out.push_str(&row.size.to_string());
        out.push_str(
            "</D:getcontentlength></D:prop><D:status>HTTP/1.1 200 OK</D:status></D:propstat></D:response>\n",
        );
    }
    out.push_str("</D:multistatus>\n");
    out
}

fn xml_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

fn encode_href(parts: &[String], leaf: &str) -> String {
    let mut names: Vec<&str> = parts.iter().map(String::as_str).collect();
    if parts.is_empty() {
        if leaf.is_empty() {
            return "/".to_string();
        }
        names.push(leaf);
    } else if !leaf.is_empty() && names.last().copied() != Some(leaf) {
        names.push(leaf);
    }
    let mut out = String::from("/");
    for (index, seg) in names.iter().enumerate() {
        if index > 0 {
            out.push('/');
        }
        for byte in seg.bytes() {
            if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
                out.push(byte as char);
            } else {
                out.push('%');
                out.push(HEX[(byte >> 4) as usize] as char);
                out.push(HEX[(byte & 15) as usize] as char);
            }
        }
    }
    out
}

struct Spot {
    parent: PathBuf,
    full: PathBuf,
}

struct RealFile {
    real: PathBuf,
    dir: bool,
    len: u64,
}

async fn canonical_root(root: &Path) -> Result<PathBuf, StatusCode> {
    tokio::fs::canonicalize(root)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)
}

fn segments(relative: &str) -> Result<Vec<String>, ()> {
    if relative.as_bytes().contains(&0) {
        return Err(());
    }
    let mut out = Vec::new();
    for seg in relative.split(['/', '\\']) {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." || seg.contains(':') {
            return Err(());
        }
        out.push(seg.to_string());
    }
    Ok(out)
}

async fn walk(base: &Path, relative: &str, create_parents: bool) -> Result<Spot, StatusCode> {
    let parts = segments(relative).map_err(|_| StatusCode::BAD_REQUEST)?;
    let Some((name, dirs)) = parts.split_last() else {
        return Err(StatusCode::CONFLICT);
    };
    let mut current = base.to_path_buf();
    for dir in dirs {
        let next = current.join(dir);
        match tokio::fs::symlink_metadata(&next).await {
            Ok(_) => {
                let real = tokio::fs::canonicalize(&next)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if !inside(base, &real) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                let meta = tokio::fs::metadata(&real)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if !meta.is_dir() {
                    return Err(StatusCode::CONFLICT);
                }
                current = real;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {
                if !create_parents {
                    return Err(StatusCode::CONFLICT);
                }
                tokio::fs::create_dir(&next)
                    .await
                    .map_err(|_| StatusCode::CONFLICT)?;
                let real = tokio::fs::canonicalize(&next)
                    .await
                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                if !inside(base, &real) {
                    return Err(StatusCode::BAD_REQUEST);
                }
                current = real;
            }
            Err(_) => return Err(StatusCode::FORBIDDEN),
        }
    }
    Ok(Spot {
        full: current.join(name),
        parent: current,
    })
}

async fn real_inside(base: &Path, parts: &[String]) -> Result<RealFile, StatusCode> {
    let mut full = base.to_path_buf();
    for part in parts {
        full.push(part);
    }
    let real = match tokio::fs::canonicalize(&full).await {
        Ok(real) => real,
        Err(err) if err.kind() == ErrorKind::NotFound => return Err(StatusCode::NOT_FOUND),
        Err(_) => return Err(StatusCode::BAD_REQUEST),
    };
    if !inside(base, &real) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let meta = tokio::fs::metadata(&real)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    Ok(RealFile {
        real,
        dir: meta.is_dir(),
        len: meta.len(),
    })
}

fn inside(base: &Path, path: &Path) -> bool {
    path.starts_with(base)
}

async fn path_is_dir(path: &Path) -> Result<bool, StatusCode> {
    match tokio::fs::symlink_metadata(path).await {
        Ok(meta) if meta.is_dir() => Ok(true),
        Ok(_) => Ok(false),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(false),
        Err(_) => Err(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

async fn same_place(src: &Path, dest: &Path) -> bool {
    match tokio::fs::canonicalize(dest).await {
        Ok(real) => real == src,
        Err(_) => false,
    }
}

async fn stream_copy(src: &Path, parent: &Path, dest: &Path) -> Result<(), StatusCode> {
    let temp = temp_path(parent);
    let copied = async {
        let mut input = tokio::fs::File::open(src)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let mut output = tokio::fs::File::create(&temp)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        tokio::io::copy(&mut input, &mut output)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        output
            .sync_all()
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        drop(output);
        drop(input);
        replace_file(&temp, dest).await
    }
    .await;
    if copied.is_err() {
        let _ = tokio::fs::remove_file(&temp).await;
    }
    copied
}

async fn replace_file(temp: &Path, dest: &Path) -> Result<(), StatusCode> {
    if path_is_dir(dest).await? {
        return Err(StatusCode::CONFLICT);
    }
    if tokio::fs::rename(temp, dest).await.is_ok() {
        return Ok(());
    }
    if path_is_dir(dest).await? {
        return Err(StatusCode::CONFLICT);
    }
    if tokio::fs::symlink_metadata(dest).await.is_ok() {
        tokio::fs::remove_file(dest)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    }
    tokio::fs::rename(temp, dest)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

fn temp_path(parent: &Path) -> PathBuf {
    static TEMP_SEQ: AtomicU64 = AtomicU64::new(1);
    let mut bytes = [0u8; 8];
    if SystemRandom::new().fill(&mut bytes).is_err() {
        bytes = TEMP_SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes();
    }
    let mut name = String::from(".nginr-");
    for byte in bytes {
        name.push(HEX[(byte >> 4) as usize] as char);
        name.push(HEX[(byte & 15) as usize] as char);
    }
    name.push_str(".part");
    parent.join(name)
}

const HEX: &[u8; 16] = b"0123456789abcdef";

fn host_eq(dest_host: &str, request_host: &str) -> bool {
    let dest = if let Some(rest) = dest_host.strip_prefix('[') {
        rest.split_once(']')
            .map(|(name, _)| name)
            .unwrap_or(dest_host)
    } else {
        dest_host.split(':').next().unwrap_or(dest_host)
    };
    !dest.is_empty() && dest.eq_ignore_ascii_case(request_host)
}

fn percent_decode_path(input: &str) -> Result<String, ()> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len() {
                return Err(());
            }
            let hi = hex_val(bytes[index + 1])?;
            let lo = hex_val(bytes[index + 2])?;
            out.push((hi << 4) | lo);
            index += 3;
        } else {
            out.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(out).map_err(|_| ())
}

fn hex_val(byte: u8) -> Result<u8, ()> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(()),
    }
}

#[derive(Default)]
struct Track {
    handler: [u8; 4],
    timescale: u32,
    duration: u64,
    stts: Vec<(u32, u32)>,
    stss: Vec<u32>,
    stsc: Vec<(u32, u32)>,
    sample_size: u32,
    sizes: Vec<u32>,
    chunks: Vec<u64>,
}

struct AtomSpan {
    kind: [u8; 4],
    body: usize,
    end: usize,
}

fn find_moov(buf: &[u8], entire: bool) -> Result<&[u8], ()> {
    let mut index = 0;
    while let Some(atom) = atom_at(buf, index, entire)? {
        if atom.kind == *b"moov" {
            return Ok(&buf[atom.body..atom.end]);
        }
        index = atom.end;
    }
    Err(())
}

fn atom_at(buf: &[u8], index: usize, allow_rest: bool) -> Result<Option<AtomSpan>, ()> {
    if index == buf.len() {
        return Ok(None);
    }
    if index + 8 > buf.len() {
        return Err(());
    }
    let size32 = u32::from_be_bytes(buf[index..index + 4].try_into().map_err(|_| ())?);
    let kind: [u8; 4] = buf[index + 4..index + 8].try_into().map_err(|_| ())?;
    let (header, total) = match size32 {
        0 if allow_rest => {
            let total = buf.len() - index;
            if total < 8 {
                return Err(());
            }
            (8usize, total)
        }
        0 => return Err(()),
        1 => {
            if index + 16 > buf.len() {
                return Err(());
            }
            let wide = u64::from_be_bytes(buf[index + 8..index + 16].try_into().map_err(|_| ())?);
            let total = usize::try_from(wide).map_err(|_| ())?;
            if total < 16 {
                return Err(());
            }
            (16usize, total)
        }
        size if size < 8 => return Err(()),
        size => (8usize, usize::try_from(size).map_err(|_| ())?),
    };
    let end = index.checked_add(total).ok_or(())?;
    if end > buf.len() {
        return Err(());
    }
    Ok(Some(AtomSpan {
        kind,
        body: index + header,
        end,
    }))
}

fn walk_moov(buf: &[u8], tracks: &mut Vec<Track>) -> Result<(), ()> {
    let mut index = 0;
    while let Some(atom) = atom_at(buf, index, false)? {
        let body = &buf[atom.body..atom.end];
        match atom.kind.as_slice() {
            b"trak" => {
                tracks.push(Track::default());
                walk_moov(body, tracks)?;
            }
            b"mdia" | b"minf" | b"stbl" | b"edts" | b"dinf" => walk_moov(body, tracks)?,
            b"mdhd" => fill_mdhd(body, tracks)?,
            b"hdlr" => fill_hdlr(body, tracks)?,
            b"stts" => fill_pairs(body, 8, tracks, |track, count, delta| {
                track.stts.push((count, delta));
            })?,
            b"stss" => fill_stss(body, tracks)?,
            b"stsc" => fill_stsc(body, tracks)?,
            b"stsz" => fill_stsz(body, tracks)?,
            b"stco" => fill_chunks(body, false, tracks)?,
            b"co64" => fill_chunks(body, true, tracks)?,
            _ => {}
        }
        index = atom.end;
    }
    Ok(())
}

fn last_track(tracks: &mut [Track]) -> Result<&mut Track, ()> {
    tracks.last_mut().ok_or(())
}

fn fill_mdhd(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let version = *body.first().ok_or(())?;
    if version == 0 {
        track.timescale = u32_at(body, 12)?;
        track.duration = u64::from(u32_at(body, 16)?);
    } else if version == 1 {
        track.timescale = u32_at(body, 20)?;
        track.duration = u64_at(body, 24)?;
    } else {
        return Err(());
    }
    if track.timescale == 0 {
        return Err(());
    }
    Ok(())
}

fn fill_hdlr(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let start = 8;
    if body.len() < start + 4 {
        return Err(());
    }
    track.handler = body[start..start + 4].try_into().map_err(|_| ())?;
    Ok(())
}

fn fill_pairs(
    body: &[u8],
    entry: usize,
    tracks: &mut [Track],
    mut push: impl FnMut(&mut Track, u32, u32),
) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let count = entry_count(body, entry)?;
    let mut at = 8;
    for _ in 0..count {
        let first = u32_at(body, at)?;
        let second = u32_at(body, at + 4)?;
        push(track, first, second);
        at += entry;
    }
    Ok(())
}

fn fill_stss(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let count = entry_count(body, 4)?;
    let mut at = 8;
    for _ in 0..count {
        track.stss.push(u32_at(body, at)?);
        at += 4;
    }
    Ok(())
}

fn fill_stsc(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let count = entry_count(body, 12)?;
    let mut at = 8;
    for _ in 0..count {
        let first = u32_at(body, at)?;
        let samples = u32_at(body, at + 4)?;
        track.stsc.push((first, samples));
        at += 12;
    }
    Ok(())
}

fn fill_stsz(body: &[u8], tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    track.sample_size = u32_at(body, 4)?;
    let count = u32_at(body, 8)?;
    if track.sample_size == 0 {
        let bytes = usize::try_from(count)
            .map_err(|_| ())?
            .checked_mul(4)
            .ok_or(())?;
        if body.len() < 12 + bytes {
            return Err(());
        }
        let mut at = 12;
        for _ in 0..count {
            track.sizes.push(u32_at(body, at)?);
            at += 4;
        }
    }
    Ok(())
}

fn fill_chunks(body: &[u8], wide: bool, tracks: &mut [Track]) -> Result<(), ()> {
    let track = last_track(tracks)?;
    let width = if wide { 8 } else { 4 };
    let count = entry_count(body, width)?;
    let mut at = 8;
    for _ in 0..count {
        let offset = if wide {
            u64_at(body, at)?
        } else {
            u64::from(u32_at(body, at)?)
        };
        track.chunks.push(offset);
        at += width;
    }
    Ok(())
}

fn entry_count(body: &[u8], entry: usize) -> Result<u32, ()> {
    let count = u32_at(body, 4)?;
    let bytes = usize::try_from(count)
        .map_err(|_| ())?
        .checked_mul(entry)
        .ok_or(())?;
    if body.len() < 8 + bytes {
        return Err(());
    }
    Ok(count)
}

fn u32_at(buf: &[u8], at: usize) -> Result<u32, ()> {
    let end = at.checked_add(4).ok_or(())?;
    let bytes = buf.get(at..end).ok_or(())?;
    Ok(u32::from_be_bytes(bytes.try_into().map_err(|_| ())?))
}

fn u64_at(buf: &[u8], at: usize) -> Result<u64, ()> {
    let end = at.checked_add(8).ok_or(())?;
    let bytes = buf.get(at..end).ok_or(())?;
    Ok(u64::from_be_bytes(bytes.try_into().map_err(|_| ())?))
}

fn pick_track(tracks: &[Track]) -> Option<&Track> {
    let ready = |track: &&Track| {
        track.timescale > 0
            && !track.stts.is_empty()
            && !track.stsc.is_empty()
            && !track.chunks.is_empty()
    };
    tracks
        .iter()
        .find(|track| track.handler == *b"vide" && ready(track))
        .or_else(|| tracks.iter().find(ready))
}

fn sample_at(stts: &[(u32, u32)], ticks: u64) -> Result<u64, Mp4Fail> {
    let mut passed = 0u64;
    let mut index = 0u64;
    for &(count, delta) in stts {
        let count = u64::from(count);
        let delta = u64::from(delta);
        if count == 0 {
            continue;
        }
        let span = count.checked_mul(delta).ok_or(Mp4Fail::File)?;
        let end = passed.checked_add(span).ok_or(Mp4Fail::File)?;
        if ticks < end {
            let into = (ticks - passed).checked_div(delta).unwrap_or(0);
            let into = into.min(count - 1);
            return Ok(index + into);
        }
        passed = end;
        index = index.checked_add(count).ok_or(Mp4Fail::File)?;
    }
    Err(Mp4Fail::Past)
}

fn previous_sync(stss: &[u32], sample: u64) -> u64 {
    let want = sample + 1;
    let mut best = 0u64;
    let mut seen = false;
    for &number in stss {
        if number == 0 {
            continue;
        }
        if u64::from(number) <= want {
            best = u64::from(number) - 1;
            seen = true;
        } else {
            break;
        }
    }
    if seen {
        best
    } else {
        0
    }
}

fn sample_offset(track: &Track, sample: u64) -> Result<u64, ()> {
    let mut first_sample = 0u64;
    for index in 0..track.stsc.len() {
        let start_chunk = u64::from(track.stsc[index].0);
        let per_chunk = u64::from(track.stsc[index].1);
        if start_chunk == 0 || per_chunk == 0 {
            return Err(());
        }
        let end_chunk = if index + 1 < track.stsc.len() {
            u64::from(track.stsc[index + 1].0)
        } else {
            u64::try_from(track.chunks.len()).map_err(|_| ())? + 1
        };
        if end_chunk <= start_chunk {
            return Err(());
        }
        let nchunks = end_chunk - start_chunk;
        let nsamples = nchunks.checked_mul(per_chunk).ok_or(())?;
        let end_sample = first_sample.checked_add(nsamples).ok_or(())?;
        if sample < end_sample {
            let into = sample - first_sample;
            let chunk_index = (start_chunk - 1) + into / per_chunk;
            let sample_in_chunk = into % per_chunk;
            let chunk_at = usize::try_from(chunk_index).map_err(|_| ())?;
            let chunk_off = *track.chunks.get(chunk_at).ok_or(())?;
            let extra = bytes_before(track, sample - sample_in_chunk, sample_in_chunk)?;
            return chunk_off.checked_add(extra).ok_or(());
        }
        first_sample = end_sample;
    }
    Err(())
}

fn bytes_before(track: &Track, first: u64, count: u64) -> Result<u64, ()> {
    if track.sample_size > 0 {
        return u64::from(track.sample_size).checked_mul(count).ok_or(());
    }
    let start = usize::try_from(first).map_err(|_| ())?;
    let count = usize::try_from(count).map_err(|_| ())?;
    let end = start.checked_add(count).ok_or(())?;
    if end > track.sizes.len() {
        return Err(());
    }
    let mut sum = 0u64;
    for size in &track.sizes[start..end] {
        sum = sum.checked_add(u64::from(*size)).ok_or(())?;
    }
    Ok(sum)
}

const MAX_PIXELS: u64 = 25_000_000;

#[derive(Debug)]
pub(crate) enum ImageOut {
    Empty,
    Bytes {
        content_type: &'static str,
        body: Vec<u8>,
    },
}

#[derive(Debug)]
pub(crate) enum ImageFail {
    NotImage,
    TooBig,
}

/// Заголовок JPEG, PNG или GIF. Пиксели не читаются. Слишком большой кадр — [`ImageFail::TooBig`].
#[cfg(test)]
pub(crate) fn filter_image(
    bytes: &[u8],
    mode: ImageFilter,
    quality: u8,
) -> Result<ImageOut, ImageFail> {
    filter_image_observed(bytes, mode, quality, None)
}

/// То же для `spawn_blocking`: родитель `CURRENT` захватывается до ухода в
/// блокирующий поток, иначе task-local контекст там уже не виден.
pub(crate) async fn filter_image_blocking(
    bytes: Vec<u8>,
    mode: ImageFilter,
    quality: u8,
) -> Result<Result<ImageOut, ImageFail>, tokio::task::JoinError> {
    let parent = trace::current();
    tokio::task::spawn_blocking(move || {
        filter_image_observed(&bytes, mode, quality, parent.as_ref())
    })
    .await
}

fn filter_image_observed(
    bytes: &[u8],
    mode: ImageFilter,
    quality: u8,
    parent: Option<&trace::TraceContext>,
) -> Result<ImageOut, ImageFail> {
    let mut span = match parent {
        Some(parent) => {
            trace::start_child_with(parent, "http.image_filter", trace::SpanKind::Internal)
        }
        None => trace::start_child("http.image_filter", trace::SpanKind::Internal),
    };
    let recording = span.is_recording();
    if recording {
        span.set_str("operation", image_operation(mode));
        span.set_i64("in_bytes", trace_len(bytes.len()));
    }
    let result = filter_image_core(bytes, mode, quality);
    match &result {
        Ok(out) => {
            if recording {
                let out_len = match out {
                    ImageOut::Empty => 0,
                    ImageOut::Bytes { body, .. } => body.len(),
                };
                span.set_i64("out_bytes", trace_len(out_len));
            }
            span.finish_with("complete");
        }
        Err(fail) => {
            if recording {
                span.set_i64("out_bytes", 0);
                span.record_error(image_fail_kind(fail));
            }
            span.finish_with("error");
        }
    }
    result
}

fn filter_image_core(bytes: &[u8], mode: ImageFilter, quality: u8) -> Result<ImageOut, ImageFail> {
    let (width, height) = image_header(bytes)?;
    if u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(ImageFail::TooBig);
    }
    match mode {
        ImageFilter::Off => Err(ImageFail::NotImage),
        ImageFilter::Test => Ok(ImageOut::Empty),
        ImageFilter::Size => {
            let body = format!("{{\"width\":{width},\"height\":{height}}}");
            Ok(ImageOut::Bytes {
                content_type: "application/json",
                body: body.into_bytes(),
            })
        }
        ImageFilter::Rotate(degrees) => {
            let image = turn(decode_image(bytes)?, degrees);
            jpeg_bytes(image, quality)
        }
        ImageFilter::Resize { width, height } => {
            let image = decode_image(bytes)?.resize_exact(
                width,
                height,
                image::imageops::FilterType::Triangle,
            );
            jpeg_bytes(image, quality)
        }
        ImageFilter::Crop { width, height } => {
            let image = crop_box(decode_image(bytes)?, width, height);
            jpeg_bytes(image, quality)
        }
    }
}

fn image_operation(mode: ImageFilter) -> &'static str {
    match mode {
        ImageFilter::Off => "off",
        ImageFilter::Test => "test",
        ImageFilter::Size => "size",
        ImageFilter::Rotate(_) => "rotate",
        ImageFilter::Resize { .. } => "resize",
        ImageFilter::Crop { .. } => "crop",
    }
}

fn image_fail_kind(fail: &ImageFail) -> &'static str {
    match fail {
        ImageFail::NotImage => "not_image",
        ImageFail::TooBig => "too_big",
    }
}

fn trace_len(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn image_header(bytes: &[u8]) -> Result<(u32, u32), ImageFail> {
    let Some((width, height)) = png_size(bytes)
        .or_else(|| jpeg_size(bytes))
        .or_else(|| gif_size(bytes))
    else {
        return Err(ImageFail::NotImage);
    };
    if width == 0 || height == 0 {
        return Err(ImageFail::NotImage);
    }
    Ok((width, height))
}

fn png_size(bytes: &[u8]) -> Option<(u32, u32)> {
    const SIG: &[u8] = b"\x89PNG\r\n\x1a\n";
    if bytes.len() < 24 || &bytes[..8] != SIG {
        return None;
    }
    if &bytes[12..16] != b"IHDR" {
        return None;
    }
    let width = u32::from_be_bytes(bytes[16..20].try_into().ok()?);
    let height = u32::from_be_bytes(bytes[20..24].try_into().ok()?);
    Some((width, height))
}

fn gif_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 10 {
        return None;
    }
    if &bytes[..6] != b"GIF87a" && &bytes[..6] != b"GIF89a" {
        return None;
    }
    let width = u32::from(u16::from_le_bytes([bytes[6], bytes[7]]));
    let height = u32::from(u16::from_le_bytes([bytes[8], bytes[9]]));
    Some((width, height))
}

fn jpeg_size(bytes: &[u8]) -> Option<(u32, u32)> {
    if bytes.len() < 4 || bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return None;
    }
    let mut index = 2usize;
    while index + 1 < bytes.len() {
        if bytes[index] != 0xFF {
            return None;
        }
        while index < bytes.len() && bytes[index] == 0xFF {
            index += 1;
        }
        if index >= bytes.len() {
            return None;
        }
        let marker = bytes[index];
        index += 1;
        if marker == 0xD8 || marker == 0xD9 || (0xD0..=0xD7).contains(&marker) {
            continue;
        }
        if index + 1 >= bytes.len() {
            return None;
        }
        let len = usize::from(u16::from_be_bytes([bytes[index], bytes[index + 1]]));
        if len < 2 || index + len > bytes.len() {
            return None;
        }
        if sof_marker(marker) {
            if len < 7 {
                return None;
            }
            let height = u32::from(u16::from_be_bytes([bytes[index + 3], bytes[index + 4]]));
            let width = u32::from(u16::from_be_bytes([bytes[index + 5], bytes[index + 6]]));
            return Some((width, height));
        }
        if marker == 0xDA {
            return None;
        }
        index += len;
    }
    None
}

fn sof_marker(marker: u8) -> bool {
    matches!(marker, 0xC0..=0xCF) && marker != 0xC4 && marker != 0xC8 && marker != 0xCC
}

fn decode_image(bytes: &[u8]) -> Result<DynamicImage, ImageFail> {
    let reader = image::ImageReader::new(std::io::Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| ImageFail::NotImage)?;
    match reader.format() {
        Some(image::ImageFormat::Jpeg | image::ImageFormat::Png | image::ImageFormat::Gif) => {}
        _ => return Err(ImageFail::NotImage),
    }
    let mut decoder = reader.into_decoder().map_err(|_| ImageFail::NotImage)?;
    let (width, height) = decoder.dimensions();
    if width == 0 || height == 0 || u64::from(width) * u64::from(height) > MAX_PIXELS {
        return Err(ImageFail::TooBig);
    }
    let mut limits = image::Limits::default();
    limits.max_alloc = Some(MAX_PIXELS.saturating_mul(8));
    decoder
        .set_limits(limits)
        .map_err(|_| ImageFail::NotImage)?;
    DynamicImage::from_decoder(decoder).map_err(|_| ImageFail::NotImage)
}

fn turn(image: DynamicImage, degrees: u16) -> DynamicImage {
    match degrees {
        90 => image.rotate90(),
        180 => image.rotate180(),
        _ => image.rotate270(),
    }
}

fn crop_box(image: DynamicImage, width: u32, height: u32) -> DynamicImage {
    let source_w = image.width().max(1);
    let source_h = image.height().max(1);
    let target_aspect = f64::from(width) / f64::from(height);
    let source_aspect = f64::from(source_w) / f64::from(source_h);
    let (crop_w, crop_h) = if source_aspect > target_aspect {
        let crop_w = fit_u32(f64::from(source_h) * target_aspect, source_w);
        (crop_w, source_h)
    } else {
        let crop_h = fit_u32(f64::from(source_w) / target_aspect, source_h);
        (source_w, crop_h)
    };
    let x = source_w.saturating_sub(crop_w) / 2;
    let y = source_h.saturating_sub(crop_h) / 2;
    let mut image = image;
    image.crop(x, y, crop_w, crop_h).resize_exact(
        width,
        height,
        image::imageops::FilterType::Triangle,
    )
}

fn fit_u32(value: f64, limit: u32) -> u32 {
    if !value.is_finite() || value < 1.0 {
        return 1;
    }
    if value >= f64::from(limit) {
        return limit;
    }
    value.round() as u32
}

fn jpeg_bytes(image: DynamicImage, quality: u8) -> Result<ImageOut, ImageFail> {
    let rgb = image.to_rgb8();
    let mut body = Vec::new();
    let encoder = image::codecs::jpeg::JpegEncoder::new_with_quality(&mut body, quality);
    encoder
        .write_image(
            rgb.as_raw(),
            rgb.width(),
            rgb.height(),
            image::ExtendedColorType::Rgb8,
        )
        .map_err(|_| ImageFail::NotImage)?;
    Ok(ImageOut::Bytes {
        content_type: "image/jpeg",
        body,
    })
}

#[derive(Debug)]
pub(crate) struct XsltOut {
    pub content_type: String,
    pub body: String,
}

#[derive(Debug)]
pub(crate) enum XsltFail {
    Outside,
    Bad,
}

/// Раскрывает параметры стиля. Неизвестный `$` уже отвергнут при запуске.
pub(crate) fn xslt_values(
    spec: &Extra,
    mut req: Option<&mut vars::Req<'_>>,
) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(spec.xslt_params.len());
    for param in &spec.xslt_params {
        let value = if let Some(req) = req.as_mut() {
            req.expand(&param.value).unwrap_or_default()
        } else {
            param.value.as_static().unwrap_or("").to_string()
        };
        out.push((param.name.clone(), value));
    }
    out
}

/// Преобразование без резолвера: чужой файл и сеть отсюда не открываются.
#[cfg(test)]
pub(crate) fn transform_xml(
    sheet_dir: &Path,
    sheet: &str,
    doc: &str,
    params: &[(String, String)],
) -> Result<XsltOut, XsltFail> {
    transform_xml_observed(sheet_dir, sheet, doc, params, None)
}

/// Вариант для `spawn_blocking` с захватом `CURRENT` до перехода в
/// блокирующий поток.
pub(crate) async fn transform_xml_blocking(
    sheet_dir: PathBuf,
    sheet: String,
    doc: String,
    params: Vec<(String, String)>,
) -> Result<Result<XsltOut, XsltFail>, tokio::task::JoinError> {
    let parent = trace::current();
    tokio::task::spawn_blocking(move || {
        transform_xml_observed(&sheet_dir, &sheet, &doc, &params, parent.as_ref())
    })
    .await
}

fn transform_xml_observed(
    sheet_dir: &Path,
    sheet: &str,
    doc: &str,
    params: &[(String, String)],
    parent: Option<&trace::TraceContext>,
) -> Result<XsltOut, XsltFail> {
    let mut span = match parent {
        Some(parent) => {
            trace::start_child_with(parent, "http.xslt_transform", trace::SpanKind::Internal)
        }
        None => trace::start_child("http.xslt_transform", trace::SpanKind::Internal),
    };
    let recording = span.is_recording();
    if recording {
        span.set_i64("in_bytes", trace_len(doc.len()));
        span.set_i64("stylesheet_bytes", trace_len(sheet.len()));
        span.set_i64("params_count", trace_len(params.len()));
    }
    let result = transform_xml_core(sheet_dir, sheet, doc, params);
    match &result {
        Ok(out) => {
            if recording {
                span.set_i64("out_bytes", trace_len(out.body.len()));
            }
            span.finish_with("complete");
        }
        Err(fail) => {
            if recording {
                span.set_i64("out_bytes", 0);
                span.record_error(xslt_fail_kind(fail));
            }
            span.finish_with("error");
        }
    }
    result
}

fn xslt_fail_kind(fail: &XsltFail) -> &'static str {
    match fail {
        XsltFail::Outside => "outside",
        XsltFail::Bad => "bad",
    }
}

fn transform_xml_core(
    sheet_dir: &Path,
    sheet: &str,
    doc: &str,
    params: &[(String, String)],
) -> Result<XsltOut, XsltFail> {
    let sheet = sheet.strip_prefix('\u{feff}').unwrap_or(sheet);
    let doc = doc.strip_prefix('\u{feff}').unwrap_or(doc);
    if xml_asks_outside(sheet) || xml_asks_outside(doc) || stylesheet_outside(sheet, sheet_dir) {
        return Err(XsltFail::Outside);
    }
    let compiled = Stylesheet::compile_str(sheet).map_err(|_| XsltFail::Bad)?;
    let source = Tree::parse_str(doc).map_err(|_| XsltFail::Bad)?;
    let mut parameters = Parameters::new().with_step_limit(100_000);
    for (name, value) in params {
        parameters = parameters.with_parameter(name.as_str(), AtomicValue::string(value.as_str()));
    }
    let result = compiled
        .transform_with(&source.root(), &parameters)
        .map_err(|_| XsltFail::Bad)?;
    let content_type = media_type(result.output_properties().effective_media_type());
    Ok(XsltOut {
        content_type,
        body: result.into_string(),
    })
}

fn media_type(raw: &str) -> String {
    let base = raw.split(';').next().unwrap_or("").trim();
    let ok = !base.is_empty()
        && base.len() <= 64
        && base
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'-' | b'.' | b'+'));
    if ok {
        base.to_ascii_lowercase()
    } else {
        "text/xml".to_string()
    }
}

fn xml_asks_outside(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut index = 0;
    while index + 9 < bytes.len() {
        if (bytes[index..].starts_with(b"<!DOCTYPE") || bytes[index..].starts_with(b"<!ENTITY"))
            && decl_is_external(&bytes[index..])
        {
            return true;
        }
        index += 1;
    }
    false
}

fn decl_is_external(bytes: &[u8]) -> bool {
    let mut quote = 0u8;
    let mut depth = 0i32;
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
            index += 1;
            continue;
        }
        if byte == b'"' || byte == b'\'' {
            quote = byte;
            index += 1;
            continue;
        }
        if byte == b'[' {
            depth += 1;
            index += 1;
            continue;
        }
        if byte == b']' {
            depth -= 1;
            index += 1;
            continue;
        }
        if byte == b'>' && depth <= 0 {
            return false;
        }
        if keyword_at(bytes, index, b"SYSTEM") || keyword_at(bytes, index, b"PUBLIC") {
            return true;
        }
        index += 1;
    }
    false
}

fn keyword_at(bytes: &[u8], index: usize, word: &[u8]) -> bool {
    let end = index + word.len();
    if end > bytes.len() || &bytes[index..end] != word {
        return false;
    }
    let before = index == 0 || !bytes[index - 1].is_ascii_alphanumeric();
    let after = end == bytes.len() || !bytes[end].is_ascii_alphanumeric();
    before && after
}

fn stylesheet_outside(sheet: &str, dir: &Path) -> bool {
    if calls_outside(sheet) {
        return true;
    }
    module_hrefs(sheet)
        .into_iter()
        .any(|href| same_directory_file(dir, href).is_none())
}

fn calls_outside(sheet: &str) -> bool {
    let bytes = sheet.as_bytes();
    let names: [&[u8]; 4] = [b"document", b"doc", b"unparsed-text", b"collection"];
    let mut index = 0;
    while index < bytes.len() {
        if names.iter().any(|name| call_at(bytes, index, name)) {
            return true;
        }
        index += 1;
    }
    false
}

fn call_at(bytes: &[u8], index: usize, word: &[u8]) -> bool {
    if index > 0 {
        let prev = bytes[index - 1];
        if prev.is_ascii_alphanumeric() || prev == b'_' || prev == b'-' {
            return false;
        }
    }
    let end = index + word.len();
    if end > bytes.len() || &bytes[index..end] != word {
        return false;
    }
    if end < bytes.len() {
        let next = bytes[end];
        if next.is_ascii_alphanumeric() || next == b'_' || next == b'-' {
            return false;
        }
    }
    let mut cursor = end;
    while cursor < bytes.len() && bytes[cursor].is_ascii_whitespace() {
        cursor += 1;
    }
    cursor < bytes.len() && bytes[cursor] == b'('
}

fn module_hrefs(sheet: &str) -> Vec<&str> {
    let bytes = sheet.as_bytes();
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'<' {
            if let Some((href, next)) = include_at(sheet, index) {
                out.push(href);
                index = next;
                continue;
            }
        }
        index += 1;
    }
    out
}

fn include_at(sheet: &str, start: usize) -> Option<(&str, usize)> {
    let bytes = sheet.as_bytes();
    let mut index = start + 1;
    if index < bytes.len() && matches!(bytes[index], b'/' | b'!' | b'?') {
        return None;
    }
    let name_at = index;
    while index < bytes.len() && name_byte(bytes[index]) {
        index += 1;
    }
    if index == name_at {
        return None;
    }
    let name = &sheet[name_at..index];
    let local = name.rsplit(':').next().unwrap_or(name);
    if local != "include" && local != "import" {
        return None;
    }
    let tag_end = tag_end_at(bytes, index)?;
    let href = attr_value(&sheet[index..tag_end], "href")?;
    Some((href, tag_end))
}

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b':' | b'_' | b'-' | b'.')
}

fn tag_end_at(bytes: &[u8], mut index: usize) -> Option<usize> {
    let mut quote = 0u8;
    while index < bytes.len() {
        let byte = bytes[index];
        if quote != 0 {
            if byte == quote {
                quote = 0;
            }
        } else if byte == b'"' || byte == b'\'' {
            quote = byte;
        } else if byte == b'>' {
            return Some(index);
        }
        index += 1;
    }
    None
}

fn attr_value<'a>(tag: &'a str, name: &str) -> Option<&'a str> {
    let bytes = tag.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if attr_name_at(bytes, index, name.as_bytes()) {
            index += name.len();
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index >= bytes.len() || bytes[index] != b'=' {
                return None;
            }
            index += 1;
            while index < bytes.len() && bytes[index].is_ascii_whitespace() {
                index += 1;
            }
            if index >= bytes.len() {
                return None;
            }
            let quote = bytes[index];
            if quote != b'"' && quote != b'\'' {
                return None;
            }
            let value_at = index + 1;
            let end = tag[value_at..].find(quote as char)? + value_at;
            return Some(&tag[value_at..end]);
        }
        index += 1;
    }
    None
}

fn attr_name_at(bytes: &[u8], index: usize, name: &[u8]) -> bool {
    let end = index + name.len();
    if end > bytes.len() || &bytes[index..end] != name {
        return false;
    }
    let before = index == 0 || !name_byte(bytes[index - 1]);
    let after = end == bytes.len() || bytes[end].is_ascii_whitespace() || bytes[end] == b'=';
    before && after
}

fn same_directory_file(dir: &Path, href: &str) -> Option<PathBuf> {
    if href.is_empty() || href.contains("://") || href.bytes().any(|byte| byte == 0) {
        return None;
    }
    let path = Path::new(href);
    if path.is_absolute() {
        return None;
    }
    if path.components().any(|item| {
        matches!(
            item,
            std::path::Component::ParentDir | std::path::Component::RootDir
        )
    }) {
        return None;
    }
    let mut names = path
        .components()
        .filter(|item| !matches!(item, std::path::Component::CurDir));
    let std::path::Component::Normal(name) = names.next()? else {
        return None;
    };
    if names.next().is_some() {
        return None;
    }
    let name = name.to_str()?;
    if name.contains([':', '\\', '/']) {
        return None;
    }
    Some(dir.join(name))
}

/// Поля одного span. Тело, Authorization, Cookie и Set-Cookie сюда не входят.
pub struct SpanNote {
    pub service: String,
    pub name: String,
    pub method: String,
    pub path: String,
    pub status: u16,
    pub duration_ms: u64,
    pub attributes: Vec<(String, String)>,
    pub resource: Vec<(String, String)>,
    pub endpoint: Option<OtelUrl>,
}

/// Запись после ответа. POST уходит отдельной задачей и не держит клиента.
pub fn emit_span(note: SpanNote) {
    tracing::info!(
        target: "otel",
        service = %note.service,
        name = %note.name,
        method = %note.method,
        path = %note.path,
        status = note.status,
        duration_ms = note.duration_ms,
        "span"
    );
    let Some(endpoint) = note.endpoint.clone() else {
        return;
    };
    let body = span_json(&note);
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(1), post_span(endpoint, body)).await;
    });
}

fn span_json(note: &SpanNote) -> Vec<u8> {
    let value = serde_json::json!({
        "service": note.service,
        "name": note.name,
        "method": note.method,
        "path": note.path,
        "status": note.status,
        "duration_ms": note.duration_ms,
        "attributes": pair_map(&note.attributes),
        "resource": pair_map(&note.resource),
    });
    serde_json::to_vec(&value).unwrap_or_default()
}

fn pair_map(pairs: &[(String, String)]) -> serde_json::Map<String, serde_json::Value> {
    let mut map = serde_json::Map::new();
    for (key, value) in pairs {
        map.insert(key.clone(), serde_json::Value::String(value.clone()));
    }
    map
}

async fn post_span(url: OtelUrl, body: Vec<u8>) -> Result<(), ()> {
    let addr = tokio::net::lookup_host((url.host.as_str(), url.port))
        .await
        .map_err(|_| ())?
        .next()
        .ok_or(())?;
    let tcp = TcpStream::connect(addr).await.map_err(|_| ())?;
    if url.https {
        let name = ServerName::try_from(url.host.clone()).map_err(|_| ())?;
        let tls = TlsConnector::from(https_client())
            .connect(name, tcp)
            .await
            .map_err(|_| ())?;
        send_post(TokioIo::new(tls), &url, body).await
    } else {
        send_post(TokioIo::new(tcp), &url, body).await
    }
}

fn https_client() -> Arc<ClientConfig> {
    static CONFIG: OnceLock<Arc<ClientConfig>> = OnceLock::new();
    Arc::clone(CONFIG.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        let versions: &[&SupportedProtocolVersion] =
            &[&rustls::version::TLS12, &rustls::version::TLS13];
        let config = ClientConfig::builder_with_provider(crate::tls::ring_provider())
            .with_protocol_versions(versions)
            .expect("версии tls")
            .with_root_certificates(roots)
            .with_no_client_auth();
        Arc::new(config)
    }))
}

async fn send_post<IO>(io: TokioIo<IO>, url: &OtelUrl, body: Vec<u8>) -> Result<(), ()>
where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, connection) = http1::Builder::new().handshake(io).await.map_err(|_| ())?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let host = host_header(url);
    let request = Request::builder()
        .method(Method::POST)
        .uri(&url.path)
        .header(header::HOST, host)
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::CONTENT_LENGTH, body.len())
        .header(header::CONNECTION, "close")
        .body(Full::new(Bytes::from(body)))
        .map_err(|_| ())?;
    let response = sender.send_request(request).await.map_err(|_| ())?;
    let _ = response.status();
    let _ = response.into_body().collect().await;
    Ok(())
}

fn host_header(url: &OtelUrl) -> String {
    let plain = (!url.https && url.port == 80) || (url.https && url.port == 443);
    if plain {
        return url.host.clone();
    }
    if url.host.contains(':') {
        format!("[{}]:{}", url.host, url.port)
    } else {
        format!("{}:{}", url.host, url.port)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rounded_size_and_utc_stamp() {
        assert_eq!(human_size(12), "12");
        assert_eq!(human_size(1536), "2K");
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
            blocked: false,
            server_names: false,
            exact: vec!["example.com".to_string()],
            suffix: Vec::new(),
        };
        assert!(referer_allows(&rules, None, Some("t")));
        assert!(!referer_allows(
            &rules,
            Some("http://evil.test/x"),
            Some("t")
        ));
        assert!(referer_allows(
            &rules,
            Some("http://example.com/a"),
            Some("t")
        ));
    }

    use std::net::SocketAddr;
    use std::path::Path;
    use std::time::Duration;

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
                "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ autoindex on; autoindex_exact_size off; }} location /json/ {{ alias \"{root}\"; autoindex on; autoindex_format json; }} }}"
            ),
        );
        let running = Running::boot(dir.path()).await;
        let html = ask(running.addr, &get("/", &[])).await;
        let page = body_of(&html);
        assert!(html.contains("HTTP/1.1 200"), "{html}");
        assert!(page.contains("href=\"shown.txt\""), "{page}");
        assert!(page.contains("2K"), "{page}");
        assert!(!page.contains("href=\"../\""), "{page}");
        assert!(!page.contains("href=\"a..b\""), "{page}");
        assert!(!page.contains("outside.txt"), "{page}");
        let file = ask(running.addr, &get("/shown.txt", &[])).await;
        assert_eq!(body_of(&file), "x".repeat(1536).as_str());
        assert!(!body_of(&file).contains("<html"));
        let json = ask(running.addr, &get("/json/", &[])).await;
        let list = body_of(&json);
        assert!(list.starts_with('['), "{list}");
        assert!(list.contains("\"shown.txt\""), "{list}");
        assert!(!list.contains('<'), "{list}");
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
        assert!(body.contains("Reading: 0 Writing: 0 Waiting: 0 "), "{body}");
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
            &format!(
                "server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ userid on; }} }}"
            ),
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

    #[test]
    fn not_yet_accepted_directive_fails_load() {
        let err = load_err(
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { root /tmp; secure_link a; } } }\n",
        );
        assert!(err.contains("secure_link"), "{err}");
        assert!(err.contains("ещё не принимается"), "{err}");
        let xml = load_err(
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { root /tmp; autoindex_format xml; } } }\n",
        );
        assert!(xml.contains("ещё не принимается"), "{xml}");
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
    fn dav_access_is_not_accepted_and_mp4_buffer_is_unknown() {
        let denied = load_err(
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { dav_access user:rw; } } }\n",
        );
        assert!(denied.contains("dav_access"), "{denied}");
        assert!(denied.contains("ещё не принимается"), "{denied}");
        let rate = load_err(
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { mp4_limit_rate on; } } }\n",
        );
        assert!(rate.contains("mp4_limit_rate"), "{rate}");
        assert!(rate.contains("ещё не принимается"), "{rate}");
        let unknown = load_err(
            "events { worker_connections 8; } http { mp4_buffer_size 512k; server { listen 127.0.0.1:9; root /tmp; } }\n",
        );
        assert!(unknown.contains("неизвестная директива"), "{unknown}");
        assert!(unknown.contains("mp4_buffer_size"), "{unknown}");
        let max = load_err(
            "events { worker_connections 8; } http { mp4_max_buffer_size 1m; server { listen 127.0.0.1:9; root /tmp; } }\n",
        );
        assert!(max.contains("неизвестная директива"), "{max}");
        assert!(max.contains("mp4_max_buffer_size"), "{max}");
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
                "server {{ listen 127.0.0.1:0; root \"{root}\"; location /seek/ {{ mp4; }} location /key/ {{ mp4; mp4_start_key_frame on; }} location /late/ {{ mp4; }} }}"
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
            75,
        )
        .unwrap_err();
        assert!(matches!(err, ImageFail::TooBig), "{err:?}");
        let png = noisy_png(32, 32);
        let jpeg = filter_image(
            &png,
            ImageFilter::Resize {
                width: 8,
                height: 8,
            },
            75,
        )
        .unwrap();
        let ImageOut::Bytes { content_type, body } = jpeg else {
            panic!("не jpeg");
        };
        assert_eq!(content_type, "image/jpeg");
        assert!(body.starts_with(&[0xFF, 0xD8]));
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
        for name in [
            "image_filter_interlace on",
            "image_filter_sharpen 10",
            "image_filter_transparency off",
            "image_filter_webp_quality 80",
        ] {
            let err = load_err(&format!(
                "events {{ worker_connections 8; }} http {{ server {{ listen 127.0.0.1:9; location / {{ {name}; }} }} }}\n"
            ));
            assert!(err.contains("ещё не принимается"), "{name}: {err}");
        }
        let entities = load_err(
            "events { worker_connections 8; } http { xml_external_entities on; server { listen 127.0.0.1:9; } }\n",
        );
        assert!(
            entities.contains("xml_external_entities on не принимается"),
            "{entities}"
        );
        let xml_entities = load_err(
            "events { worker_connections 8; } http { xml_entities /tmp/a.dtd; server { listen 127.0.0.1:9; } }\n",
        );
        assert!(
            xml_entities.contains("ещё не принимается"),
            "{xml_entities}"
        );
        let modified = load_err(
            "events { worker_connections 8; } http { xslt_last_modified on; server { listen 127.0.0.1:9; } }\n",
        );
        assert!(modified.contains("ещё не принимается"), "{modified}");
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
        assert!(head.to_ascii_lowercase().contains("image/jpeg"), "{head}");
        assert!(
            body.starts_with(&[0xFF, 0xD8]),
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

    #[test]
    fn geoip_url_and_bad_file_and_otel_context_do_not_start() {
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
        write_conf(
            dir.path(),
            &format!(
                "otel_trace_context propagate; server {{ listen 127.0.0.1:9; root \"{root}\"; }}"
            ),
        );
        let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
        assert!(err.to_string().contains("ещё не принимается"), "{err}");
        std::fs::write(
            dir.path().join("nginx.conf"),
            "events { worker_connections 8; } stream { geoip_country a.mmdb; server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:9; } }\n",
        )
        .unwrap();
        let err = crate::config::load(dir.path().join("nginx.conf")).unwrap_err();
        assert!(err.to_string().contains("ещё не принимается"), "{err}");
    }

    #[tokio::test]
    async fn otel_on_posts_status_without_authorization_or_body() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        tokio::spawn(async move {
            let mut first = true;
            loop {
                let wait = if first {
                    Duration::from_secs(2)
                } else {
                    Duration::from_millis(250)
                };
                first = false;
                let next = timeout(wait, listener.accept()).await;
                let Ok(Ok((mut socket, _))) = next else {
                    break;
                };
                let body = read_posted(&mut socket).await;
                let _ = tx.send(body).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                    )
                    .await;
            }
        });
        let dir = tempfile::tempdir().unwrap();
        let root = slash(dir.path());
        write_conf(
            dir.path(),
            &format!(
                "otel_trace on; otel_exporter {{ endpoint http://127.0.0.1:{port}/v1/traces; }} server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 ok; }} }}"
            ),
        );
        let running = Running::boot(dir.path()).await;
        let request = "POST / HTTP/1.1\r\nHost: t\r\nConnection: close\r\nAuthorization: Bearer AUTHTOKEN-9f3c\r\nContent-Length: 14\r\n\r\nBODYTOKEN-9f3c";
        let response = ask(running.addr, request).await;
        assert!(response.contains("200"), "{response}");
        let posted = timeout(Duration::from_secs(2), rx.recv())
            .await
            .unwrap()
            .unwrap();
        let text = String::from_utf8_lossy(&posted);
        let value: serde_json::Value = serde_json::from_slice(&posted).unwrap();
        assert_eq!(value["status"], 200, "{text}");
        assert!(!text.contains("AUTHTOKEN-9f3c"), "{text}");
        assert!(!text.contains("BODYTOKEN-9f3c"), "{text}");
        if let Ok(Some(extra)) = timeout(Duration::from_millis(600), rx.recv()).await {
            panic!("второй POST {extra:?}");
        }
        running.stop().await;
    }

    #[tokio::test]
    async fn otel_off_performs_no_post() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let dir = tempfile::tempdir().unwrap();
        let root = slash(dir.path());
        write_conf(
            dir.path(),
            &format!(
                "otel_trace off; otel_exporter {{ endpoint http://127.0.0.1:{port}/v1/traces; }} server {{ listen 127.0.0.1:0; root \"{root}\"; location / {{ return 200 ok; }} }}"
            ),
        );
        let running = Running::boot(dir.path()).await;
        let response = ask(running.addr, &get("/", &[])).await;
        assert!(response.contains("200"), "{response}");
        let accepted = timeout(Duration::from_millis(400), listener.accept()).await;
        assert!(accepted.is_err(), "otel_trace off отправил POST");
        running.stop().await;
    }

    async fn read_posted(socket: &mut TcpStream) -> Vec<u8> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = socket.read(&mut tmp).await.unwrap();
            if n == 0 {
                break;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(end) = buf.windows(4).position(|item| item == b"\r\n\r\n") {
                let headers = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                let mut length = 0usize;
                for line in headers.lines() {
                    if let Some(value) = line.strip_prefix("content-length:") {
                        length = value.trim().parse().unwrap_or(0);
                    }
                }
                let start = end + 4;
                if buf.len() >= start + length {
                    return buf[start..start + length].to_vec();
                }
            }
        }
        buf
    }

    struct MmdbNode {
        left: u32,
        right: u32,
    }

    fn country_mmdb(ip: std::net::Ipv4Addr, code: &str) -> Vec<u8> {
        let mut record = Vec::new();
        mmdb_size(&mut record, 7, 1);
        mmdb_string(&mut record, "country");
        mmdb_size(&mut record, 7, 1);
        mmdb_string(&mut record, "iso_code");
        mmdb_string(&mut record, code);
        mmdb_file(&[(ip, record)], "GeoIP2-Country")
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

    fn extra_trace_attr<'a>(
        span: &'a trace::SpanData,
        key: &str,
    ) -> Option<&'a trace::AttributeValue> {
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
        let plain = filter_image_blocking(b"plain".to_vec(), ImageFilter::Test, 75)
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
                75,
            )
            .await
        })
        .await
        .unwrap()
        .unwrap();
        let ImageOut::Bytes { body, .. } = outcome else {
            panic!("ожидался JPEG");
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
            let first = filter_image_blocking(bad, ImageFilter::Size, 75)
                .await
                .unwrap();
            let second = filter_image_blocking(
                huge,
                ImageFilter::Resize {
                    width: 8,
                    height: 8,
                },
                75,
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
            transform_xml_blocking(PathBuf::from("styles"), NOTE_SHEET.to_string(), doc, params)
                .await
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
}
