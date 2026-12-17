//! `ngx_http_charset_filter_module`: bounded subset.
//!
//! Поддерживаются `charset NAME|off`, `source_charset NAME`,
//! `override_charset on|off` и `charset_types`; кодировки, которые умеет
//! `encoding_rs` (UTF-8, windows-1251/cp1251, KOI8-R, KOI8-U, windows-1252,
//! ISO-8859-*, IBM866, …). Пользовательские `charset_map` не разбираются и
//! отвергаются парсером конфига: работают только встроенные направления
//! перекодировки `encoding_rs`.
//!
//! Семантика заголовка повторяет `ngx_http_charset_header_filter`:
//! * `charset off` (или не задан) — фильтр выключен;
//! * если в `Content-Type` уже есть `charset`, а `override_charset off` —
//!   ответ не трогается (ни заголовок, ни тело);
//! * иначе целевая кодировка — `charset`, исходная — `charset` из
//!   `Content-Type` (при `override_charset on`) либо `source_charset`;
//! * без `source_charset` (или при совпадении исходной и целевой) меняется
//!   только `Content-Type`; тело не перекодируется;
//! * если исходная кодировка неизвестна/не поддерживается, либо направление
//!   перекодировки невозможно — ответ не трогается (в nginx это
//!   `no "charset_map" ...` в лог и `ngx_http_next_header_filter`);
//! * при `Content-Encoding` перекодировка и правка заголовка не выполняются;
//! * для 301/302 `charset` в ответ не дописывается (как `ngx_http_set_charset`).
//!
//! Отличие от nginx: перекодируется только уже буферизованное тело с
//! известным `Content-Length < max_body` (как остальные правки тела в NGINR);
//! при неизвестной/слишком большой длине ответ остаётся как был, заголовок не
//! переписывается. Потоковой перекодировки нет. Для `HEAD` заголовок
//! переписывается, а `Content-Length` не пересчитывается.
//!
//! Встроенная MIME-таблица NGINR содержит `charset=utf-8` для text/*, поэтому
//! для статики `charset windows-1251` без `override_charset on` nginx-подобно
//! считается ответом, у которого charset уже задан, и не срабатывает.

use encoding_rs::Encoding;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::StatusCode;

use crate::config::BodyEdit;

/// `ngx_http_charset_default_types` из nginx.
pub(crate) const DEFAULT_TYPES: &[&str] = &[
    "text/html",
    "text/xml",
    "text/plain",
    "text/vnd.wap.wml",
    "application/javascript",
    "application/rss+xml",
];

pub(crate) fn default_types() -> Vec<String> {
    DEFAULT_TYPES
        .iter()
        .map(|item| (*item).to_string())
        .collect()
}

/// Есть ли включённый charset-фильтр (для раннего выхода и trace-флага).
pub(crate) fn configured(edit: &BodyEdit) -> bool {
    edit.charset.is_some() || edit.charset_utf8
}

/// Кодировка по метке из конфига или `Content-Type`. `encoding_rs` понимает
/// алиасы (`cp1251`, `koi8r`, `UTF8`, …). UTF-16/заменяющие кодировки не
/// принимаем: для HTTP-тела и перекодировки они не подходят.
pub(crate) fn resolve(label: &str) -> Option<&'static Encoding> {
    let label = label.trim();
    if label.is_empty() {
        return None;
    }
    let encoding = Encoding::for_label(label.as_bytes())?;
    match encoding.name() {
        "UTF-16LE" | "UTF-16BE" | "replacement" | "x-user-defined" => None,
        _ => Some(encoding),
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Recode {
    pub(crate) from: &'static Encoding,
    pub(crate) to: &'static Encoding,
}

/// Итог header-фазы: новый `Content-Type` и, если нужно, направление
/// перекодировки тела.
pub(crate) struct Plan {
    pub(crate) header: HeaderValue,
    pub(crate) recode: Option<Recode>,
}

struct ParsedType<'a> {
    /// MIME без параметров.
    media: &'a str,
    /// Значение первого параметра `charset` (без кавычек).
    charset: Option<&'a str>,
    /// Байтовый индекс `;`, с которого начинается параметр `charset`.
    charset_start: Option<usize>,
}

fn parse_content_type(raw: &str) -> ParsedType<'_> {
    let media_end = raw.find(';').unwrap_or(raw.len());
    let media = raw[..media_end].trim();
    let mut offset = media_end;
    while offset < raw.len() {
        // raw[offset] == b';'
        let part_start = offset + 1;
        let part_end = raw[part_start..]
            .find(';')
            .map(|index| part_start + index)
            .unwrap_or(raw.len());
        let part = raw[part_start..part_end].trim();
        if let Some(eq) = part.find('=') {
            let name = part[..eq].trim();
            if !name.eq_ignore_ascii_case("charset") {
                offset = part_end;
                continue;
            }
            let mut value = part[eq + 1..].trim();
            if let Some(stripped) = value.strip_prefix('"') {
                value = stripped;
            }
            if let Some(stripped) = value.strip_suffix('"') {
                value = stripped;
            }
            return ParsedType {
                media,
                charset: Some(value),
                charset_start: Some(offset),
            };
        }
        offset = part_end;
    }
    ParsedType {
        media,
        charset: None,
        charset_start: None,
    }
}

/// `ngx_http_header_filter`: перед `; charset=` пишется часть `Content-Type`
/// до параметра charset (как `content_type_len` nginx), поэтому параметры
/// после charset теряются, а сам charset заменяется на целевой.
fn make_header(raw: &str, parsed: &ParsedType<'_>, destination: &str) -> Option<HeaderValue> {
    let base = match parsed.charset_start {
        Some(start) => raw[..start].trim_end(),
        None => raw.trim_end(),
    };
    let mut value = String::with_capacity(base.len() + destination.len() + 11);
    value.push_str(base);
    value.push_str("; charset=");
    value.push_str(destination);
    HeaderValue::from_str(&value).ok()
}

fn has_content_encoding(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_ENCODING)
        .is_some_and(|value| !value.is_empty())
}

fn media_allowed(media: &str, types: &[String]) -> bool {
    !media.is_empty()
        && types
            .iter()
            .any(|item| item == "*" || item.eq_ignore_ascii_case(media))
}

/// Header-фаза nginx charset-фильтра. `None` — фильтр не срабатывает и ответ
/// (включая заголовки) остаётся нетронутым.
pub(crate) fn plan(status: StatusCode, headers: &HeaderMap, edit: &BodyEdit) -> Option<Plan> {
    let destination = edit.charset.as_deref().or(if edit.charset_utf8 {
        Some("utf-8")
    } else {
        None
    })?;
    // ngx_http_set_charset: для 301/302 charset в ответ не ставится.
    if matches!(status.as_u16(), 301 | 302) {
        return None;
    }
    let raw = headers.get(header::CONTENT_TYPE)?.to_str().ok()?;
    if raw.trim().is_empty() {
        return None;
    }
    let parsed = parse_content_type(raw);
    let dst = resolve(destination)?;
    let header = make_header(raw, &parsed, destination)?;
    let recode = if let Some(source) = parsed.charset {
        // ngx_http_destination_charset: charset уже в ответе — без
        // override_charset on фильтр не вмешивается.
        if !edit.override_charset {
            return None;
        }
        // Неизвестная исходная кодировка — как no_charset_map: без изменений.
        let src = resolve(source)?;
        if src == dst {
            None
        } else {
            Some(Recode { from: src, to: dst })
        }
    } else {
        // charset_types проверяется только когда charset в ответе отсутствует.
        if !media_allowed(parsed.media, &edit.charset_types) {
            return None;
        }
        match edit.source_charset.as_deref() {
            None => None,
            Some(source) => {
                let src = resolve(source)?;
                if src == dst {
                    None
                } else {
                    Some(Recode { from: src, to: dst })
                }
            }
        }
    };
    // ngx_http_charset_header_filter: при Content-Encoding и реальной
    // перекодировке ответ не трогается.
    if recode.is_some() && has_content_encoding(headers) {
        return None;
    }
    Some(Plan { header, recode })
}

/// Перекодировка буферизованного тела. Невалидные последовательности исходной
/// кодировки и несопоставимые символы `encoding_rs` заменяет на U+FFFD /
/// числовые HTML-ссылки — как nginx для несопоставимых символов UTF-8.
pub(crate) fn convert(bytes: &[u8], recode: Recode) -> Vec<u8> {
    if recode.from == recode.to {
        return bytes.to_vec();
    }
    // Без BOM-sniffing: nginx перекодирует байты как есть и не меняет
    // исходную кодировку из-за BOM в начале тела.
    let (text, _) = recode.from.decode_without_bom_handling(bytes);
    let (out, _, _) = recode.to.encode(&text);
    out.into_owned()
}
