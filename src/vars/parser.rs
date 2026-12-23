//! Разбор и валидация шаблонов, имён переменных, regex-паттернов и долей split.

use std::cell::Cell;
use std::collections::HashSet;

use super::template::{Piece, Template};

thread_local! {
    /// Был ли при разборе шаблонов текущего потока `$otel_*` (для mutual
    /// exclusion nginx OTel с TRACE-001 на этапе загрузки конфига).
    static OTEL_VAR_SEEN: Cell<bool> = const { Cell::new(false) };
}

pub(crate) fn reset_otel_var_seen() {
    OTEL_VAR_SEEN.with(|seen| seen.set(false));
}

pub(crate) fn otel_var_seen() -> bool {
    OTEL_VAR_SEEN.with(|seen| seen.get())
}

pub fn parse_template(
    raw: &str,
    allow_captures: bool,
    known: &HashSet<String>,
) -> Result<Template, String> {
    parse_template_mode(raw, allow_captures, known, false, false)
}

/// Шаблон значения `auth_request_set`. Дополнительно (и только здесь)
/// принимает runtime-переменные upstream, которые вычисляются по
/// auth-подзапросу. В остальных директивах они по-прежнему неизвестны.
pub fn parse_auth_template(raw: &str, known: &HashSet<String>) -> Result<Template, String> {
    parse_template_mode(raw, false, known, true, false)
}

/// Шаблон значения stream-директивы. Набор встроенных переменных у stream
/// свой: HTTP-переменные (`$host`, `$uri`, `$http_*`, ...) здесь недоступны.
pub fn parse_stream_template(
    raw: &str,
    allow_captures: bool,
    known: &HashSet<String>,
) -> Result<Template, String> {
    parse_template_mode(raw, allow_captures, known, false, true)
}

fn parse_template_mode(
    raw: &str,
    allow_captures: bool,
    known: &HashSet<String>,
    allow_auth_runtime: bool,
    stream: bool,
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
                stream,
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
            stream,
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
    stream: bool,
) -> Result<(), String> {
    if name.starts_with("otel_") {
        OTEL_VAR_SEEN.with(|seen| seen.set(true));
    }
    if !literal.is_empty() {
        pieces.push(Piece::Text(std::mem::take(literal)));
    }
    if allow_captures && name.len() == 1 && matches!(name.as_bytes()[0], b'1'..=b'9') {
        pieces.push(Piece::Capture(name.as_bytes()[0] - b'0'));
        return Ok(());
    }
    if !template_var_known(name, known, stream)
        && !(allow_auth_runtime && is_auth_runtime_var(name))
    {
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

/// Встроенные переменные stream-сессии (`ngx_stream_core_module`,
/// `ngx_stream_ssl_preread_module`, `ngx_stream_upstream_module`).
/// HTTP-каталог здесь намеренно не используется, чтобы `$host`/`$uri` не
/// принимались в stream. Имена взяты из `ngx_stream_core_variables`,
/// `ngx_stream_upstream_vars` и `ngx_stream_ssl_preread_module`; сложные
/// SSL/PROXY protocol/connection переменные сюда не входят.
pub fn is_stream_builtin(name: &str) -> bool {
    matches!(
        name,
        "remote_addr"
            | "binary_remote_addr"
            | "remote_port"
            | "server_addr"
            | "server_port"
            | "server_name"
            | "ssl_preread_server_name"
            | "protocol"
            | "status"
            | "bytes_sent"
            | "bytes_received"
            | "session_time"
            | "upstream_addr"
            | "upstream_bytes_sent"
            | "upstream_bytes_received"
            | "upstream_connect_time"
            | "upstream_session_time"
            | "time_local"
            | "msec"
            | "time_iso8601"
            | "nginx_version"
            | "pid"
            | "hostname"
            | "geoip_country_code"
            | "geoip_city"
            | "geoip_org"
    )
}

pub fn stream_var_known(name: &str, known: &HashSet<String>) -> bool {
    is_stream_builtin(name) || known.contains(name)
}

fn template_var_known(name: &str, known: &HashSet<String>, stream: bool) -> bool {
    if stream {
        stream_var_known(name, known)
    } else {
        var_known(name, known)
    }
}

pub fn is_builtin(name: &str) -> bool {
    matches!(
        name,
        "uri"
            | "document_uri"
            | "request_uri"
            | "args"
            | "query_string"
            | "host"
            | "remote_addr"
            | "binary_remote_addr"
            | "proxy_protocol_addr"
            | "proxy_protocol_port"
            | "proxy_protocol_server_addr"
            | "proxy_protocol_server_port"
            | "scheme"
            | "request_scheme"
            | "request_method"
            | "server_name"
            | "server_protocol"
            | "nginx_version"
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
            | "geoip_org"
            | "geoip_country_code3"
            | "geoip_country_name"
            | "geoip_city_country_code"
            | "geoip_city_country_code3"
            | "geoip_city_country_name"
            | "geoip_city_continent_code"
            | "geoip_region"
            | "geoip_region_name"
            | "geoip_postal_code"
            | "geoip_latitude"
            | "geoip_longitude"
            | "geoip_dma_code"
            | "geoip_area_code"
            | "uid_got"
            | "uid_set"
            | "hostname"
            | "pid"
            | "secure_link"
            | "secure_link_expires"
            | "fastcgi_script_name"
            | "fastcgi_path_info"
            | "upstream_cache_status"
            | "document_root"
            | "realpath_root"
            | "request_filename"
            | "invalid_referer"
            | "modern_browser"
            | "ancient_browser"
            | "msie"
            | "otel_trace_id"
            | "otel_span_id"
            | "otel_parent_id"
            | "otel_parent_sampled"
    ) || name.starts_with("arg_")
        || name.starts_with("http_")
        || name.starts_with("cookie_")
        || name.starts_with("sent_http_")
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
