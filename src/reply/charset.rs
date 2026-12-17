//! `ngx_http_charset_filter_module`: bounded subset.
//!
//! Поддерживаются `charset NAME|off`, `source_charset NAME`,
//! `override_charset on|off`, `charset_types` и пользовательские таблицы
//! `charset_map from to { ... }`. Без пользовательской таблицы для пары
//! используются встроенные направления `encoding_rs` (UTF-8,
//! windows-1251/cp1251, KOI8-R, KOI8-U, windows-1252, ISO-8859-*, IBM866, …).
//! Пользовательская таблица для пары имеет приоритет над встроенной;
//! `charset_map` задаётся только в http и действует для всех location.
//!
//! Синтаксис и значения `charset_map` повторяют
//! `ngx_http_charset_map_block`/`ngx_http_charset_map`:
//! * заголовок — две разные кодировки; та же пара (в любом направлении)
//!   повторно запрещена;
//! * каждая строка блока — ровно два hex-значения `src dst`;
//! * для цели, отличной от UTF-8, оба значения — hex-байт ≤ 0xFF
//!   (`80 20`), таблица byte→byte;
//! * для цели `utf-8` левое значение — hex-байт исходной кодировки, правое —
//!   hex-байты UTF-8 одного символа BMP (`C0 D18E`), таблица
//!   символ→UTF-8 и обратная кодовая точка→байт;
//! * по умолчанию (без строки) байты 0x00..0x7F отображаются в себя, байты
//!   0x80..0xFF — в `?`; строки переопределяют значения, повтор строки
//!   допустим (побеждает последняя, как в nginx);
//! * `utf-8` может быть только целевой кодировкой (`charset_map X utf-8`), как
//!   и в nginx: при `to != utf-8` правые значения всегда однобайтовые.
//!
//! Семантика заголовка повторяет `ngx_http_charset_header_filter`:
//! * `charset off` (или не задан) — фильтр выключен;
//! * если в `Content-Type` уже есть `charset`, а `override_charset off` —
//!   ответ не трогается (ни заголовок, ни тело);
//! * иначе целевая кодировка — `charset`, исходная — `charset` из
//!   `Content-Type` (при `override_charset on`) либо `source_charset`;
//! * без `source_charset` (или при совпадении исходной и целевой) меняется
//!   только `Content-Type`; тело не перекодируется;
//! * если для пары нет ни пользовательской таблицы, ни встроенной
//!   перекодировки — ответ не трогается (в nginx это `no "charset_map" ...`
//!   в лог и `ngx_http_next_header_filter`);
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

use std::collections::BTreeMap;

use encoding_rs::Encoding;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::StatusCode;

use crate::config::{BodyEdit, CharsetMap};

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

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// `ngx_hextoi` + проверка `<= 255`: любое непустое hex-число (ведущие нули
/// допустимы), значение не больше байта.
pub(crate) fn parse_hex_byte(text: &str) -> Option<u8> {
    if text.is_empty() {
        return None;
    }
    let mut value: u32 = 0;
    for byte in text.bytes() {
        let digit = u32::from(hex_nibble(byte)?);
        value = value.checked_mul(16)?.checked_add(digit)?;
        if value > 255 {
            return None;
        }
    }
    Some(value as u8)
}

/// Hex-строка чётной длины → байты (правая часть `charset_map ... utf-8`).
fn parse_hex_bytes(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        out.push((hex_nibble(pair[0])? << 4) | hex_nibble(pair[1])?);
    }
    Some(out)
}

/// Собрать таблицу `charset_map from to` из пар hex-значений (как их разобрал
/// парсер конфига). Ошибки — текст без позиции; вызывающий добавляет `placed`.
pub(crate) fn build_map(
    from: &str,
    to: &str,
    entries: &[(String, String)],
) -> Result<CharsetMap, String> {
    if resolve(from).is_some_and(|encoding| encoding == encoding_rs::UTF_8) {
        return Err(format!(
            "charset_map: utf-8 допустим только как целевая кодировка ({from} {to})"
        ));
    }
    let to_utf8 = resolve(to).is_some_and(|encoding| encoding == encoding_rs::UTF_8);
    // ngx_http_charset_map_block: 0x00..0x7F — в себя, 0x80..0xFF — в '?'.
    let mut forward = [[0u8; 4]; 256];
    let mut forward_len = [1u8; 256];
    for (index, slot) in forward.iter_mut().enumerate() {
        slot[0] = if index < 128 { index as u8 } else { b'?' };
    }
    let mut reverse = [b'?'; 256];
    for (index, slot) in reverse.iter_mut().enumerate().take(128) {
        *slot = index as u8;
    }
    let mut reverse_codepoints: BTreeMap<u16, u8> = BTreeMap::new();
    if to_utf8 {
        // UTF-8→from: ASCII по умолчанию отображается в себя (dst2src[i] = i).
        for index in 0..128u16 {
            reverse_codepoints.insert(index, index as u8);
        }
    }
    for (source_hex, target_hex) in entries {
        let source = parse_hex_byte(source_hex)
            .ok_or_else(|| format!("charset_map: неверное значение \"{source_hex}\""))?;
        let source = source as usize;
        if to_utf8 {
            let bytes = parse_hex_bytes(target_hex)
                .ok_or_else(|| format!("charset_map: неверное значение \"{target_hex}\""))?;
            // NGX_UTF_LEN = 4: байт длины + до 3 байт UTF-8 (BMP).
            if bytes.is_empty() || bytes.len() > 3 {
                return Err(format!("charset_map: неверное значение \"{target_hex}\""));
            }
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| format!("charset_map: неверное значение \"{target_hex}\""))?;
            let mut chars = text.chars();
            let Some(ch) = chars.next() else {
                return Err(format!("charset_map: неверное значение \"{target_hex}\""));
            };
            let point = ch as u32;
            // ngx_http_charset_map: `if (n > 0xffff) invalid value`.
            if chars.next().is_some() || point > 0xffff {
                return Err(format!("charset_map: неверное значение \"{target_hex}\""));
            }
            forward[source] = [0u8; 4];
            forward[source][..bytes.len()].copy_from_slice(&bytes);
            forward_len[source] = bytes.len() as u8;
            reverse_codepoints.insert(point as u16, source as u8);
        } else {
            let target = parse_hex_byte(target_hex)
                .ok_or_else(|| format!("charset_map: неверное значение \"{target_hex}\""))?;
            forward[source] = [target, 0, 0, 0];
            forward_len[source] = 1;
            reverse[target as usize] = source as u8;
        }
    }
    Ok(CharsetMap {
        from: from.to_string(),
        to: to.to_string(),
        to_utf8,
        forward,
        forward_len,
        reverse,
        reverse_codepoints: reverse_codepoints.into_iter().collect(),
    })
}

/// Пользовательская таблица для направления `source`→`destination`:
/// индекс и признак обратного направления (`true` — `destination`→`source`).
pub(crate) fn custom_map(
    maps: &[CharsetMap],
    source: &str,
    destination: &str,
) -> Option<(usize, bool)> {
    let source = source.trim();
    let destination = destination.trim();
    maps.iter().enumerate().find_map(|(index, map)| {
        if map.from.eq_ignore_ascii_case(source) && map.to.eq_ignore_ascii_case(destination) {
            Some((index, false))
        } else if map.to.eq_ignore_ascii_case(source) && map.from.eq_ignore_ascii_case(destination)
        {
            Some((index, true))
        } else {
            None
        }
    })
}

#[derive(Clone, Copy)]
pub(crate) enum Recode {
    Builtin {
        from: &'static Encoding,
        to: &'static Encoding,
    },
    Custom {
        index: usize,
        reverse: bool,
    },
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

enum Pair {
    /// Одна и та же кодировка (или алиасы одной encoding_rs-кодировки) — только
    /// заголовок, без перекодировки.
    Same,
    Recode(Recode),
    /// Нет ни пользовательской таблицы, ни встроенного направления.
    Missing,
}

fn pair_recode(source: &str, destination: &str, maps: &[CharsetMap]) -> Pair {
    let source = source.trim();
    let destination = destination.trim();
    if source.eq_ignore_ascii_case(destination) {
        return Pair::Same;
    }
    // Пользовательская таблица приоритетнее встроенной encoding_rs.
    if let Some((index, reverse)) = custom_map(maps, source, destination) {
        return Pair::Recode(Recode::Custom { index, reverse });
    }
    match (resolve(source), resolve(destination)) {
        (Some(from), Some(to)) => {
            if from == to {
                Pair::Same
            } else {
                Pair::Recode(Recode::Builtin { from, to })
            }
        }
        _ => Pair::Missing,
    }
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
    let header = make_header(raw, &parsed, destination)?;
    let pair = if let Some(source) = parsed.charset {
        // ngx_http_destination_charset: charset уже в ответе — без
        // override_charset on фильтр не вмешивается.
        if !edit.override_charset {
            return None;
        }
        pair_recode(source, destination, &edit.charset_maps)
    } else {
        // charset_types проверяется только когда charset в ответе отсутствует.
        if !media_allowed(parsed.media, &edit.charset_types) {
            return None;
        }
        match edit.source_charset.as_deref() {
            None => Pair::Same,
            Some(source) => pair_recode(source, destination, &edit.charset_maps),
        }
    };
    let recode = match pair {
        Pair::Same => None,
        Pair::Recode(recode) => Some(recode),
        // Неизвестная исходная кодировка/нет направления — как no_charset_map:
        // без изменений (заголовок тоже не переписывается).
        Pair::Missing => return None,
    };
    // ngx_http_charset_header_filter: при Content-Encoding и реальной
    // перекодировке ответ не трогается.
    if recode.is_some() && has_content_encoding(headers) {
        return None;
    }
    Some(Plan { header, recode })
}

fn convert_custom_forward(map: &CharsetMap, bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        let index = byte as usize;
        let len = usize::from(map.forward_len[index]).min(4);
        out.extend_from_slice(&map.forward[index][..len]);
    }
    out
}

fn map_utf8_text(text: &str, map: &CharsetMap, out: &mut Vec<u8>) {
    for ch in text.chars() {
        let point = ch as u32;
        let mapped = if point <= 0xffff {
            map.reverse_codepoints
                .binary_search_by_key(&(point as u16), |&(stored, _)| stored)
                .ok()
                .map(|index| map.reverse_codepoints[index].1)
        } else {
            None
        };
        match mapped {
            Some(byte) => out.push(byte),
            // ngx_http_charset_recode_from_utf8: `&#%uD;` для несопоставимых.
            None => {
                out.push(b'&');
                out.push(b'#');
                out.extend_from_slice(point.to_string().as_bytes());
                out.push(b';');
            }
        }
    }
}

fn convert_custom_reverse(map: &CharsetMap, bytes: &[u8]) -> Vec<u8> {
    if !map.to_utf8 {
        // Байтовая обратная таблица: 0x00..0x7F в себя, 0x80..0xFF в '?'
        // (если строка charset_map не переопределила).
        return bytes
            .iter()
            .map(|&byte| map.reverse[byte as usize])
            .collect();
    }
    // to = utf-8: разбираем UTF-8 и ищем кодовую точку в reverse_codepoints;
    // как ngx_http_charset_recode_from_utf8: неизвестный символ → &#N;,
    // некорректная UTF-8 последовательность → '?'.
    let mut out = Vec::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(text) => {
                map_utf8_text(text, map, &mut out);
                break;
            }
            Err(err) => {
                let valid = err.valid_up_to();
                if valid > 0 {
                    if let Ok(text) = std::str::from_utf8(&rest[..valid]) {
                        map_utf8_text(text, map, &mut out);
                    }
                }
                let bad = err.error_len().unwrap_or(rest.len() - valid);
                out.resize(out.len() + bad, b'?');
                rest = &rest[valid + bad..];
            }
        }
    }
    out
}

/// Перекодировка буферизованного тела. Пользовательская таблица (если план
/// ссылается на неё) полностью заменяет встроенную; иначе — `encoding_rs`
/// без BOM-sniffing: nginx перекодирует байты как есть.
pub(crate) fn convert(bytes: &[u8], recode: Recode, maps: &[CharsetMap]) -> Vec<u8> {
    match recode {
        Recode::Builtin { from, to } => {
            if from == to {
                return bytes.to_vec();
            }
            let (text, _) = from.decode_without_bom_handling(bytes);
            let (out, _, _) = to.encode(&text);
            out.into_owned()
        }
        Recode::Custom { index, reverse } => {
            let Some(map) = maps.get(index) else {
                return bytes.to_vec();
            };
            if reverse {
                convert_custom_reverse(map, bytes)
            } else {
                convert_custom_forward(map, bytes)
            }
        }
    }
}
