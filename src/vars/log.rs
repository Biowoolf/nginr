//! Лог-фаза и её снимок: `LogSnapshot`, `LogEscape`, отрисовка `log_format`
//! и санитизация диагностики.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use hyper::HeaderMap;

use crate::extra::SecureLink;

use super::runtime::{FastcgiPolicy, HttpVars, Parts, Req};
use super::template::{Piece, Template};
use super::MAX_EXPAND;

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
    /// PROXY protocol данные соединения; переживают конец запроса, чтобы
    /// access_log-формат мог раскрыть `$proxy_protocol_*`.
    pub(crate) proxy: Option<crate::server::proxy_protocol::ProxyInfo>,
    pub secure: Option<SecureLink>,
    pub fastcgi: Option<FastcgiPolicy>,
    /// Extra (referer/browser-переменные) location'а на момент лог-фазы.
    pub extra: crate::extra::Extra,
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

impl Req<'_> {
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

    /// Безопасное для лога представление раскрытой замены rewrite: значения
    /// переменных, которые могут нести пользовательские секреты (args,
    /// заголовки, cookie, set/auth-переменные), заменяются заглушкой, а
    /// query-часть итогового значения отрезается.
    pub(super) fn expand_for_log(&mut self, template: &Template) -> String {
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

pub(super) fn log_time_local() -> String {
    log_time_local_at(
        time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc()),
    )
}

/// `$time_local` для уже снятого момента времени. Один снимок времени
/// используется всеми временными переменными одной строки access-лога.
pub(crate) fn log_time_local_at(now: time::OffsetDateTime) -> String {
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

/// `$time_iso8601`: локальное время с смещением, например
/// `2015-10-21T13:21:34+03:00`.
pub(crate) fn log_time_iso8601(now: time::OffsetDateTime) -> String {
    let minutes = now.offset().whole_minutes();
    let sign = if minutes < 0 { '-' } else { '+' };
    let minutes = minutes.unsigned_abs();
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}{}{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second(),
        sign,
        minutes / 60,
        minutes % 60,
    )
}

/// `$msec`: секунды эпохи с миллисекундным разрешением.
pub(crate) fn log_msec(now: time::OffsetDateTime) -> String {
    format!("{}.{:03}", now.unix_timestamp(), now.millisecond())
}

/// Отрисовать `log_format` с nginx-семантикой «переменная не найдена»:
/// для `escape=default` такая переменная становится `-`, для `json`/`none`
/// даёт пустую строку. В отличие от `Req::expand_log` (историческое
/// поведение HTTP) уже найденное пустое значение не превращается в `-`.
/// HTTP-лог этой функцией не пользуется, поэтому его вывод не меняется.
pub fn render_log_with<F>(
    template: &Template,
    escape: LogEscape,
    mut lookup: F,
) -> Result<String, ()>
where
    F: FnMut(&str) -> Option<String>,
{
    let mut out = String::new();
    for piece in &template.pieces {
        let part = match piece {
            Piece::Text(text) => {
                if out.len().saturating_add(text.len()) > MAX_EXPAND {
                    return Err(());
                }
                out.push_str(text);
                continue;
            }
            Piece::Var(name) => match lookup(name) {
                None => {
                    if escape == LogEscape::Default {
                        "-".to_string()
                    } else {
                        String::new()
                    }
                }
                Some(value) => escape_log(&value, escape),
            },
            // В log_format захваты запрещены парсером; шаблон с ними сюда
            // попасть не должен.
            Piece::Capture(_) => return Err(()),
        };
        if out.len().saturating_add(part.len()) > MAX_EXPAND {
            return Err(());
        }
        out.push_str(&part);
    }
    Ok(out)
}

/// `$remote_user` — имя пользователя из `Authorization: Basic`.
pub(super) fn remote_user(headers: &HeaderMap) -> String {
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
