//! Переписывание заголовков ответа апстрима: `proxy_redirect`,
//! `proxy_cookie_domain`, `proxy_cookie_path`, `proxy_cookie_flags`.
//!
//! Заголовки меняются до отдачи клиенту и до записи в кэш: тело и
//! `Content-Length` не затрагиваются. Значения `Location`/`Refresh`/
//! `Set-Cookie` не логируются.

use super::*;

use std::sync::LazyLock;

use crate::vars::{self, Req, Template};

/// Одно правило переписывания: литеральный шаблон (может содержать
/// переменные запроса) или регулярное выражение.
///
/// `Text` для `proxy_redirect`/`proxy_cookie_path` — совпадение префикса,
/// для `proxy_cookie_domain` — совпадение всего значения без учёта регистра
/// (ведущая точка значения сохраняется). `Regex` заменяет весь проверяемый
/// фрагмент (nginx-семантика `ngx_http_proxy_rewrite_regex_handler`).
#[derive(Debug, Clone)]
pub enum RewriteRule {
    Text {
        pattern: Template,
        replacement: Template,
    },
    Regex {
        pattern: regex::Regex,
        replacement: Template,
    },
}

/// Спецификация `proxy_redirect`: `default` разрешается при сборке прокси по
/// `proxy_pass` конкретного location.
#[derive(Debug, Clone)]
pub enum ProxyRedirect {
    Default,
    Rule(RewriteRule),
}

pub const COOKIE_SECURE_ON: u32 = 0x0001;
pub const COOKIE_SECURE_OFF: u32 = 0x0002;
pub const COOKIE_HTTPONLY_ON: u32 = 0x0004;
pub const COOKIE_HTTPONLY_OFF: u32 = 0x0008;
pub const COOKIE_SAMESITE_STRICT: u32 = 0x0010;
pub const COOKIE_SAMESITE_LAX: u32 = 0x0020;
pub const COOKIE_SAMESITE_NONE: u32 = 0x0040;
pub const COOKIE_SAMESITE_OFF: u32 = 0x0080;

/// Селектор cookie для `proxy_cookie_flags`.
#[derive(Debug, Clone)]
pub enum CookieName {
    Name(Template),
    Regex(regex::Regex),
}

/// Правило `proxy_cookie_flags`: имя cookie и маска флагов.
#[derive(Debug, Clone)]
pub struct CookieFlagsRule {
    pub cookie: CookieName,
    pub flags: u32,
}

/// Значения запроса, доступные шаблонам заголовков ответа. Строится один раз
/// на запрос в `drive`, поэтому `$host`, `$uri`, `$scheme`, `$request_uri`,
/// `$http_*`, `$arg_*` и т. п. разворачиваются как обычно. Переменные
/// `map`/`geo`/`split_clients` здесь пусты: `HttpVars` в прокси не передаётся.
pub(super) struct RewriteVars {
    parts: vars::Parts,
    headers: HeaderMap,
}

static EMPTY_HTTP_VARS: LazyLock<vars::HttpVars> = LazyLock::new(vars::HttpVars::default);

fn no_vars() -> &'static RewriteVars {
    static EMPTY: LazyLock<RewriteVars> = LazyLock::new(|| RewriteVars {
        parts: vars::Parts::default(),
        headers: HeaderMap::new(),
    });
    &EMPTY
}

/// Нужны ли правилам значения запроса: статические правила (включая неявный
/// `proxy_redirect default`) разворачиваются без построения `Req`.
pub(super) fn rules_need_vars(proxy: &Proxy) -> bool {
    let dynamic = |rule: &RewriteRule| match rule {
        RewriteRule::Text {
            pattern,
            replacement,
        } => pattern.as_static().is_none() || replacement.as_static().is_none(),
        RewriteRule::Regex { replacement, .. } => replacement.as_static().is_none(),
    };
    proxy.redirects.iter().any(dynamic)
        || proxy.cookie_domains.iter().any(dynamic)
        || proxy.cookie_paths.iter().any(dynamic)
        || proxy.cookie_flags.iter().any(
            |rule| matches!(&rule.cookie, CookieName::Name(name) if name.as_static().is_none()),
        )
}

impl RewriteVars {
    pub(super) fn new(input: &Drive, decoded: &str, ctx: &Ctx) -> Self {
        let host = client_host(&input.headers);
        let args = input.query.clone().unwrap_or_default();
        let content_length = input
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let parts = vars::Parts {
            uri: decoded.to_string(),
            args,
            request_uri: input.raw.clone(),
            host: host.clone(),
            remote_addr: ctx.peer.ip().to_string(),
            scheme: if ctx.https { "https" } else { "http" }.to_string(),
            method: input.method.as_str().to_string(),
            server_name: if ctx.server_name.is_empty() {
                host
            } else {
                ctx.server_name.clone()
            },
            content_length,
            protocol: protocol_line(input.version).to_string(),
            remote_port: ctx.peer.port().to_string(),
            server_addr: ctx.server_addr.clone(),
            server_port: if ctx.server_port == 0 {
                String::new()
            } else {
                ctx.server_port.to_string()
            },
            https: ctx.https,
            request_id: ctx.request_id.clone(),
            request_length: 0,
        };
        Self {
            parts,
            headers: input.headers.clone(),
        }
    }

    fn req(&self) -> Req<'static> {
        Req::from_parts(self.parts.clone(), self.headers.clone(), &EMPTY_HTTP_VARS)
    }

    /// Развернуть шаблон; `None` при переполнении (исходное значение тогда не
    /// трогаем).
    pub(super) fn expand(&self, template: &Template) -> Option<String> {
        if let Some(text) = template.as_static() {
            return Some(text.to_string());
        }
        let mut req = self.req();
        req.expand(template).ok()
    }
}

fn protocol_line(version: Version) -> &'static str {
    match version {
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// `$host`: имя из Host без порта, в нижнем регистре (как `host_name` в
/// http.rs, но без доступа к приватной функции).
fn client_host(headers: &HeaderMap) -> String {
    let Some(value) = headers
        .get(header::HOST)
        .and_then(|value| value.to_str().ok())
    else {
        return String::new();
    };
    let value = value.trim();
    let name = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once(']').map(|(host, _)| host).unwrap_or(rest)
    } else {
        value.split_once(':').map(|(host, _)| host).unwrap_or(value)
    };
    name.to_ascii_lowercase()
}

impl RewriteRule {
    fn apply(&self, value: &str, domain: bool, vars: &RewriteVars) -> Option<String> {
        match self {
            Self::Text {
                pattern,
                replacement,
            } => {
                let pattern = vars.expand(pattern)?;
                let replacement = vars.expand(replacement)?;
                if domain {
                    // nginx сравнивает Domain без учёта регистра и без ведущей
                    // точки; сама точка остаётся в результате.
                    let (dot, rest) = match value.strip_prefix('.') {
                        Some(rest) => (true, rest),
                        None => (false, value),
                    };
                    if !rest.eq_ignore_ascii_case(pattern.as_str()) {
                        return None;
                    }
                    let mut out = String::with_capacity(replacement.len() + usize::from(dot));
                    if dot {
                        out.push('.');
                    }
                    out.push_str(&replacement);
                    Some(out)
                } else {
                    let rest = value.strip_prefix(pattern.as_str())?;
                    let mut out = String::with_capacity(replacement.len() + rest.len());
                    out.push_str(&replacement);
                    out.push_str(rest);
                    Some(out)
                }
            }
            Self::Regex {
                pattern,
                replacement,
            } => {
                if !pattern.is_match(value) {
                    return None;
                }
                // Регулярное выражение заменяет весь фрагмент.
                vars.expand(replacement)
            }
        }
    }
}

fn rewrite_url(value: &str, rules: &[RewriteRule], vars: &RewriteVars) -> Option<String> {
    for rule in rules {
        if let Some(next) = rule.apply(value, false, vars) {
            return Some(next);
        }
    }
    None
}

/// `Refresh: 5; url=http://...` — переписывается только часть после `url=`
/// (поиск без учёта регистра, как `ngx_strcasestrn` в nginx).
fn rewrite_refresh(value: &str, rules: &[RewriteRule], vars: &RewriteVars) -> Option<String> {
    let at = value
        .as_bytes()
        .windows(4)
        .position(|window| window.eq_ignore_ascii_case(b"url="))?
        + 4;
    let rewritten = rewrite_url(&value[at..], rules, vars)?;
    let mut out = String::with_capacity(at + rewritten.len());
    out.push_str(&value[..at]);
    out.push_str(&rewritten);
    Some(out)
}

struct CookieAttr {
    name: String,
    value: Option<String>,
    removed: bool,
}

/// Разбиение Set-Cookie по `;` вне двойных кавычек: значение в кавычках может
/// само содержать точку с запятой и не должно ломать разбор атрибутов.
fn split_cookie(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    let mut escaped = false;
    for (index, byte) in text.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if quoted && byte == b'\\' {
            escaped = true;
            continue;
        }
        if byte == b'"' {
            quoted = !quoted;
            continue;
        }
        if byte == b';' && !quoted {
            out.push(&text[start..index]);
            start = index + 1;
        }
    }
    out.push(&text[start..]);
    out
}

fn parse_cookie(text: &str) -> Vec<CookieAttr> {
    let mut attrs = Vec::new();
    for segment in split_cookie(text) {
        let segment = segment.trim();
        if segment.is_empty() {
            continue;
        }
        match segment.find('=') {
            Some(eq) => {
                let name = segment[..eq].trim_end();
                let value = segment[eq + 1..].trim();
                attrs.push(CookieAttr {
                    name: name.to_string(),
                    value: Some(value.to_string()),
                    removed: false,
                });
            }
            None => attrs.push(CookieAttr {
                name: segment.to_string(),
                value: None,
                removed: false,
            }),
        }
    }
    attrs
}

fn serialize_cookie(attrs: &[CookieAttr]) -> String {
    let kept: Vec<&CookieAttr> = attrs.iter().filter(|attr| !attr.removed).collect();
    let mut out = String::new();
    for attr in kept {
        if !out.is_empty() {
            out.push_str("; ");
        }
        out.push_str(&attr.name);
        if let Some(value) = &attr.value {
            out.push('=');
            out.push_str(value);
        }
    }
    out
}

fn rewrite_cookie_value(
    value: &HeaderValue,
    proxy: &Proxy,
    vars: &RewriteVars,
) -> Option<HeaderValue> {
    let text = value.to_str().ok()?;
    let mut attrs = parse_cookie(text);
    // Как в nginx: без значения у первого атрибута cookie не разбирается.
    attrs.first().and_then(|attr| attr.value.as_ref())?;
    let mut changed = false;
    for attr in attrs.iter_mut().skip(1) {
        let Some(current) = attr.value.as_deref() else {
            continue;
        };
        if attr.name.eq_ignore_ascii_case("domain") && !proxy.cookie_domains.is_empty() {
            for rule in &proxy.cookie_domains {
                if let Some(next) = rule.apply(current, true, vars) {
                    attr.value = Some(next);
                    changed = true;
                    break;
                }
            }
        } else if attr.name.eq_ignore_ascii_case("path") && !proxy.cookie_paths.is_empty() {
            for rule in &proxy.cookie_paths {
                if let Some(next) = rule.apply(current, false, vars) {
                    attr.value = Some(next);
                    changed = true;
                    break;
                }
            }
        }
    }
    if !proxy.cookie_flags.is_empty() {
        let cookie_name = attrs[0].name.clone();
        if let Some(rule) = proxy.cookie_flags.iter().find(|rule| match &rule.cookie {
            CookieName::Regex(pattern) => pattern.is_match(&cookie_name),
            CookieName::Name(pattern) => vars
                .expand(pattern)
                .is_some_and(|pattern| pattern.eq_ignore_ascii_case(&cookie_name)),
        }) {
            if edit_cookie_flags(&mut attrs, rule.flags) {
                changed = true;
            }
        }
    }
    if !changed {
        return None;
    }
    HeaderValue::from_str(&serialize_cookie(&attrs)).ok()
}

/// Применить маску флагов к атрибутам cookie. Повторяет порядок nginx:
/// существующие Secure/HttpOnly/SameSite правятся на месте, отсутствующие
/// ON-флаги дописываются в конце в порядке Secure, HttpOnly, SameSite.
fn edit_cookie_flags(attrs: &mut Vec<CookieAttr>, mut flags: u32) -> bool {
    let mut changed = false;
    for attr in attrs.iter_mut().skip(1) {
        if attr.removed {
            continue;
        }
        if attr.name.eq_ignore_ascii_case("secure") {
            if flags & COOKIE_SECURE_ON != 0 {
                flags &= !COOKIE_SECURE_ON;
            } else if flags & COOKIE_SECURE_OFF != 0 {
                attr.removed = true;
                changed = true;
            }
            continue;
        }
        if attr.name.eq_ignore_ascii_case("httponly") {
            if flags & COOKIE_HTTPONLY_ON != 0 {
                flags &= !COOKIE_HTTPONLY_ON;
            } else if flags & COOKIE_HTTPONLY_OFF != 0 {
                attr.removed = true;
                changed = true;
            }
            continue;
        }
        if attr.name.eq_ignore_ascii_case("samesite") {
            let current = attr.value.as_deref().unwrap_or("").to_string();
            let target = if flags & COOKIE_SAMESITE_STRICT != 0 {
                flags &= !COOKIE_SAMESITE_STRICT;
                Some(("Strict", "strict"))
            } else if flags & COOKIE_SAMESITE_LAX != 0 {
                flags &= !COOKIE_SAMESITE_LAX;
                Some(("Lax", "lax"))
            } else if flags & COOKIE_SAMESITE_NONE != 0 {
                flags &= !COOKIE_SAMESITE_NONE;
                Some(("None", "none"))
            } else if flags & COOKIE_SAMESITE_OFF != 0 {
                attr.removed = true;
                changed = true;
                None
            } else {
                None
            };
            if let Some((canonical, lower)) = target {
                if !current.eq_ignore_ascii_case(lower) {
                    attr.name = "SameSite".to_string();
                    attr.value = Some(canonical.to_string());
                    changed = true;
                }
            }
        }
    }
    if flags & COOKIE_SECURE_ON != 0 {
        attrs.push(CookieAttr {
            name: "Secure".to_string(),
            value: None,
            removed: false,
        });
        changed = true;
    }
    if flags & COOKIE_HTTPONLY_ON != 0 {
        attrs.push(CookieAttr {
            name: "HttpOnly".to_string(),
            value: None,
            removed: false,
        });
        changed = true;
    }
    let samesite = if flags & COOKIE_SAMESITE_STRICT != 0 {
        Some("Strict")
    } else if flags & COOKIE_SAMESITE_LAX != 0 {
        Some("Lax")
    } else if flags & COOKIE_SAMESITE_NONE != 0 {
        Some("None")
    } else {
        None
    };
    if let Some(value) = samesite {
        attrs.push(CookieAttr {
            name: "SameSite".to_string(),
            value: Some(value.to_string()),
            removed: false,
        });
        changed = true;
    }
    changed
}

/// Переписать `Location`, `Refresh` и `Set-Cookie` в заголовках ответа.
/// Все прочие заголовки и их порядок сохраняются.
pub(super) fn rewrite_response_headers(
    headers: &mut HeaderMap,
    proxy: &Proxy,
    vars: Option<&RewriteVars>,
) {
    let cookies = !proxy.cookie_domains.is_empty()
        || !proxy.cookie_paths.is_empty()
        || !proxy.cookie_flags.is_empty();
    if proxy.redirects.is_empty() && !cookies {
        return;
    }
    let vars = match vars {
        Some(vars) => vars,
        None => no_vars(),
    };
    let mut out = HeaderMap::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        let rewritten = if name == header::LOCATION && !proxy.redirects.is_empty() {
            value
                .to_str()
                .ok()
                .and_then(|text| rewrite_url(text, &proxy.redirects, vars))
                .and_then(|text| HeaderValue::from_str(&text).ok())
        } else if name == header::SET_COOKIE && cookies {
            rewrite_cookie_value(value, proxy, vars)
        } else if name.as_str().eq_ignore_ascii_case("refresh") && !proxy.redirects.is_empty() {
            value
                .to_str()
                .ok()
                .and_then(|text| rewrite_refresh(text, &proxy.redirects, vars))
                .and_then(|text| HeaderValue::from_str(&text).ok())
        } else {
            None
        };
        out.append(name.clone(), rewritten.unwrap_or_else(|| value.clone()));
    }
    *headers = out;
}
