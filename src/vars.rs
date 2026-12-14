//! Переменные запроса. Подстановка копирует строку и не разбирает результат как конфиг.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;
use std::sync::Arc;

use hyper::HeaderMap;
use serde::Deserialize;

use crate::access::Net;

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
    },
    Return(ReturnTo),
    Break,
    AddHeader(HeaderAdd),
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
        text: String,
    },
    Ne {
        name: String,
        text: String,
    },
    Re {
        name: String,
        pattern: regex::Regex,
        negate: bool,
    },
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
    headers: HeaderMap,
    assigned: HashMap<String, String>,
    computed: HashMap<String, String>,
    stack: Vec<String>,
    captures: [String; 9],
    pub extra: Vec<HeaderAdd>,
    http: &'a HttpVars,
    pub redirect_location: String,
    pub body_text: String,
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
            headers,
            assigned: HashMap::new(),
            computed: HashMap::new(),
            stack: Vec::new(),
            captures: std::array::from_fn(|_| String::new()),
            extra: Vec::new(),
            http,
            redirect_location: String::new(),
            body_text: String::new(),
        }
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

    pub fn get(&mut self, name: &str) -> String {
        if let Some(value) = self.assigned.get(name) {
            return value.clone();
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

    fn builtin(&self, name: &str) -> String {
        if let Some(arg) = name.strip_prefix("arg_") {
            return arg_value(&self.args, arg);
        }
        if let Some(header) = name.strip_prefix("http_") {
            return header_value(&self.headers, header);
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
            "geoip_country_code" => self.http.geoip.country_code(&self.remote_addr),
            "geoip_city" => self.http.geoip.city_name(&self.remote_addr),
            _ => String::new(),
        }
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
}

pub fn run_ops(ops: &[Op], req: &mut Req<'_>, rewrite_log: bool) -> Effect {
    for op in ops {
        match op {
            Op::Set { name, value } => {
                let Ok(text) = req.expand(value) else {
                    return Effect::BadRequest;
                };
                req.assigned.insert(name.clone(), text);
            }
            Op::Break => return Effect::Break,
            Op::AddHeader(header) => req.extra.push(header.clone()),
            Op::Return(target) => return finish_return(target, req),
            Op::If { cond, body } => {
                if cond_holds(cond, req) {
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
            } => {
                let Some(caps) = pattern.captures(&req.uri) else {
                    continue;
                };
                if rewrite_log {
                    tracing::debug!(target: "rewrite", "rewrite");
                }
                write_captures(&mut req.captures, &caps);
                let Ok(raw) = req.expand(replacement) else {
                    return Effect::BadRequest;
                };
                match flag {
                    RewriteFlag::Redirect => {
                        return finish_redirect(302, &raw, req);
                    }
                    RewriteFlag::Permanent => {
                        return finish_redirect(301, &raw, req);
                    }
                    RewriteFlag::Last | RewriteFlag::Break => {
                        let Ok((uri, args)) = accept_rewritten(&raw) else {
                            return Effect::BadRequest;
                        };
                        req.uri = uri;
                        req.args = args;
                        return if *flag == RewriteFlag::Last {
                            Effect::Last
                        } else {
                            Effect::Break
                        };
                    }
                }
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

fn cond_holds(cond: &Cond, req: &mut Req<'_>) -> bool {
    match cond {
        Cond::Eq { name, text } => req.get(name) == *text,
        Cond::Ne { name, text } => req.get(name) != *text,
        Cond::Re {
            name,
            pattern,
            negate,
        } => {
            let value = req.get(name);
            let hit = pattern.is_match(&value);
            hit != *negate
        }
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

pub fn accept_rewritten(raw: &str) -> Result<(String, String), ()> {
    if raw.len() > MAX_URI || raw.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return Err(());
    }
    let (path, args) = raw.split_once('?').unwrap_or((raw, ""));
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

pub fn parse_template(
    raw: &str,
    allow_captures: bool,
    known: &HashSet<String>,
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
            push_name(&mut pieces, &mut literal, name, false, known)?;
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
        push_name(&mut pieces, &mut literal, name, allow_captures, known)?;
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
) -> Result<(), String> {
    if !literal.is_empty() {
        pieces.push(Piece::Text(std::mem::take(literal)));
    }
    if allow_captures && name.len() == 1 && matches!(name.as_bytes()[0], b'1'..=b'9') {
        pieces.push(Piece::Capture(name.as_bytes()[0] - b'0'));
        return Ok(());
    }
    if !var_known(name, known) {
        return Err(format!("${name}: ещё не принимается"));
    }
    pieces.push(Piece::Var(name.to_string()));
    Ok(())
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
            | "geoip_country_code"
            | "geoip_city"
    ) || name.starts_with("arg_")
        || name.starts_with("http_")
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
        assert!(accept_rewritten("/../secret").is_err());
        assert!(accept_rewritten("/%2e%2e/secret").is_err());
        assert!(accept_rewritten("/%2E%2E%2Fsecret").is_err());
        assert!(accept_rewritten("/foo/%2e%2e/secret").is_err());
        let (path, _) = accept_rewritten("/etc/passwd").unwrap();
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
}
