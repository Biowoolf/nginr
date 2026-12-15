//! W3C Trace Context / Baggage: строгий разбор, валидация и нормализация.

use super::util::{all_zero, parse_hex};

/// Строгий разбор W3C `traceparent` версии 00.
///
/// Принимается ровно 55 символов `00-<32hex>-<16hex>-<2hex>` в нижнем
/// регистре. Нулевые `trace_id`/`span_id`, другой регистр, другая версия,
/// лишние символы и пробелы отклоняются. Возвращаются `(trace_id, parent_span_id,
/// trace_flags)`; неопределённые биты flags сохраняются как есть, значим только
/// младший бит (`sampled`).
pub fn parse_traceparent(value: &str) -> Option<([u8; 16], [u8; 8], u8)> {
    let bytes = value.as_bytes();
    if bytes.len() != 55 || bytes[2] != b'-' || bytes[35] != b'-' || bytes[52] != b'-' {
        return None;
    }
    if &bytes[0..2] != b"00" {
        return None;
    }
    let trace_id = parse_hex::<16>(&bytes[3..35])?;
    let span_id = parse_hex::<8>(&bytes[36..52])?;
    let flags = parse_hex::<1>(&bytes[53..55])?[0];
    if all_zero(&trace_id) || all_zero(&span_id) {
        return None;
    }
    Some((trace_id, span_id, flags))
}

/// Границы W3C tracestate, принятые этой реализацией.
const MAX_TRACESTATE_BYTES: usize = 512;
const MAX_TRACESTATE_MEMBERS: usize = 32;
const MAX_TRACESTATE_KEY_BYTES: usize = 256;
const MAX_TRACESTATE_VALUE_BYTES: usize = 256;
/// Границы baggage (W3C допускает большие значения; здесь — осознанно
/// ограниченный, но достаточный для практики предел).
const MAX_BAGGAGE_BYTES: usize = 4096;
const MAX_BAGGAGE_MEMBERS: usize = 180;
const MAX_BAGGAGE_KEY_BYTES: usize = 256;

fn tracestate_key_char(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'*' | b'/')
}

fn valid_tracestate_key(key: &str) -> bool {
    let bytes = key.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TRACESTATE_KEY_BYTES {
        return false;
    }
    match bytes.iter().position(|&byte| byte == b'@') {
        Some(at) => {
            let tenant = &bytes[..at];
            let system = &bytes[at + 1..];
            !tenant.is_empty()
                && tenant.len() <= 241
                && (tenant[0].is_ascii_lowercase() || tenant[0].is_ascii_digit())
                && tenant.iter().all(|&byte| tracestate_key_char(byte))
                && !system.is_empty()
                && system.len() <= 14
                && system[0].is_ascii_lowercase()
                && system.iter().all(|&byte| tracestate_key_char(byte))
        }
        None => {
            bytes[0].is_ascii_lowercase() && bytes.iter().all(|&byte| tracestate_key_char(byte))
        }
    }
}

fn valid_tracestate_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_TRACESTATE_VALUE_BYTES {
        return false;
    }
    if bytes.last() == Some(&b' ') {
        return false;
    }
    bytes
        .iter()
        .all(|&byte| (0x20..=0x7e).contains(&byte) && byte != b',' && byte != b'=')
}

/// Провалидировать и нормализовать входящий W3C `tracestate`.
///
/// Принимается список `key=value` через запятую: не более 32 членов и 512
/// байт, ключи по правилам W3C (simple-key или tenant@system), значения —
/// printable ASCII 0x20..=0x7e без `,` и `=` и без пробела в конце. CR/LF,
/// прочие управляющие и не-ASCII символы отклоняются. OWS вокруг членов и
/// запятых удаляется; при ошибке возвращается `None` (заголовок игнорируется
/// целиком, неразобранные значения не передаются дальше).
pub fn validate_tracestate(value: &str) -> Option<String> {
    let raw = value.trim_matches([' ', '\t']);
    if raw.is_empty() || raw.len() > MAX_TRACESTATE_BYTES {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    let mut keys: Vec<&str> = Vec::new();
    for (index, raw_member) in raw.split(',').enumerate() {
        if index >= MAX_TRACESTATE_MEMBERS {
            return None;
        }
        let member = raw_member.trim_matches([' ', '\t']);
        if member.is_empty() {
            return None;
        }
        let (key, val) = member.split_once('=')?;
        if !valid_tracestate_key(key) || !valid_tracestate_value(val) || keys.contains(&key) {
            return None;
        }
        keys.push(key);
        if index > 0 {
            out.push(',');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(val);
    }
    if out.is_empty() || out.len() > MAX_TRACESTATE_BYTES {
        return None;
    }
    Some(out)
}

/// Провалидировать собственную vendor-запись для `tracestate`.
///
/// Формат — ровно один `key=value` по правилам [`validate_tracestate`];
/// несколько записей через запятую отклоняются. OWS по краям удаляется.
pub fn validate_tracestate_vendor(value: &str) -> Option<String> {
    let normalized = validate_tracestate(value)?;
    if normalized.contains(',') {
        return None;
    }
    Some(normalized)
}

/// Безопасно обновить `tracestate` собственной записью vendor-а.
///
/// Входящий `tracestate` (если задан) должен быть валиден, `vendor` — один
/// валидный `key=value`. Запись с тем же ключом удаляется из входящего
/// списка, собственная вставляется в начало, порядок остальных vendor-ов
/// сохраняется. Если записей больше 32 или строка длиннее 512 байт,
/// отбрасываются самые правые записи; собственная запись остаётся.
/// Невалидный `vendor` или `incoming` даёт `None` (ничего не мутируется).
pub fn merge_tracestate(incoming: Option<&str>, vendor: &str) -> Option<String> {
    let own = validate_tracestate_vendor(vendor)?;
    let own_key = own.split_once('=')?.0.to_string();
    let mut members: Vec<String> = Vec::with_capacity(MAX_TRACESTATE_MEMBERS);
    members.push(own);
    if let Some(incoming) = incoming {
        let normalized = validate_tracestate(incoming)?;
        for member in normalized.split(',') {
            let (key, _) = member.split_once('=')?;
            if key != own_key {
                members.push(member.to_string());
            }
        }
    }
    while members.len() > MAX_TRACESTATE_MEMBERS
        || tracestate_serialized_len(&members) > MAX_TRACESTATE_BYTES
    {
        if members.len() <= 1 {
            return None;
        }
        members.pop();
    }
    Some(members.join(","))
}

fn tracestate_serialized_len(members: &[String]) -> usize {
    members.iter().map(String::len).sum::<usize>() + members.len().saturating_sub(1)
}

fn baggage_tchar(byte: u8) -> bool {
    byte.is_ascii_alphanumeric()
        || matches!(
            byte,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn valid_baggage_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_BAGGAGE_KEY_BYTES && key.bytes().all(baggage_tchar)
}

/// Значение baggage: baggage-octet (printable ASCII без пробела, `"`, `,`,
/// `;`, `\`) либо корректный percent-encoding `%HH`. Знак `=` в значении
/// допустим (W3C baggage-octet его разрешает), как и пустое значение.
fn valid_baggage_value(value: &str) -> bool {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return false;
            }
            index += 3;
            continue;
        }
        if !(0x21..=0x7e).contains(&byte) || matches!(byte, b'"' | b',' | b';' | b'\\') {
            return false;
        }
        index += 1;
    }
    true
}

/// Провалидировать и нормализовать входящий W3C `baggage` (упрощённая
/// грамматика: `key=value[;property...]` через запятую).
///
/// Значения — только safe baggage-octet или корректный `%HH`; голый `%`,
/// CR/LF, управляющие и не-ASCII символы, пробелы внутри значения
/// отклоняются. Допускаются properties (`;k=v` / `;flag`), OWS вокруг
/// разделителей. Лимиты: 4096 байт, 180 членов, ключ до 256 байт. При ошибке
/// возвращается `None` — заголовок игнорируется целиком.
pub fn validate_baggage(value: &str) -> Option<String> {
    let raw = value.trim_matches([' ', '\t']);
    if raw.is_empty() || raw.len() > MAX_BAGGAGE_BYTES {
        return None;
    }
    let mut out = String::with_capacity(raw.len());
    for (index, raw_member) in raw.split(',').enumerate() {
        if index >= MAX_BAGGAGE_MEMBERS {
            return None;
        }
        let member = raw_member.trim_matches([' ', '\t']);
        if member.is_empty() {
            return None;
        }
        let mut segments = member.split(';');
        let main = segments.next().unwrap_or("").trim_matches([' ', '\t']);
        let (key, val) = main.split_once('=')?;
        let key = key.trim_matches([' ', '\t']);
        let val = val.trim_matches([' ', '\t']);
        if !valid_baggage_key(key) || !valid_baggage_value(val) {
            return None;
        }
        if index > 0 {
            out.push(',');
        }
        out.push_str(key);
        out.push('=');
        out.push_str(val);
        for raw_property in segments {
            let property = raw_property.trim_matches([' ', '\t']);
            if property.is_empty() {
                return None;
            }
            out.push(';');
            if let Some((property_key, property_value)) = property.split_once('=') {
                let property_key = property_key.trim_matches([' ', '\t']);
                let property_value = property_value.trim_matches([' ', '\t']);
                if !valid_baggage_key(property_key) || !valid_baggage_value(property_value) {
                    return None;
                }
                out.push_str(property_key);
                out.push('=');
                out.push_str(property_value);
            } else {
                if !valid_baggage_key(property) {
                    return None;
                }
                out.push_str(property);
            }
        }
    }
    if out.is_empty() || out.len() > MAX_BAGGAGE_BYTES {
        return None;
    }
    Some(out)
}

/// Одна baggage-запись с декодированным значением.
///
/// `key` — исходный ASCII-ключ (W3C не percent-декодирует ключи), `value`
/// — значение после percent-decoding. Некорректные UTF-8-последовательности
/// заменяются на `U+FFFD` (требование W3C); невалидный percent-encoding
/// отклоняется ещё на этапе валидации заголовка.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BaggageEntry {
    pub key: String,
    pub value: String,
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_lossy(value: &str) -> Option<String> {
    let bytes = value.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = hex_nibble(*bytes.get(index + 1)?)?;
            let low = hex_nibble(*bytes.get(index + 2)?)?;
            decoded.push((high << 4) | low);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    Some(String::from_utf8_lossy(&decoded).into_owned())
}

/// Percent-декодировать одно значение baggage.
///
/// Возвращает `None` для невалидного значения/percent-encoding. Невалидные
/// UTF-8-последовательности заменяются на `U+FFFD` без потери остальных
/// данных (как требует W3C для декодирования значения).
pub fn decode_baggage_value(value: &str) -> Option<String> {
    if !valid_baggage_value(value) {
        return None;
    }
    percent_decode_lossy(value)
}

fn parse_baggage_entries(header: &str) -> Option<Vec<BaggageEntry>> {
    let normalized = validate_baggage(header)?;
    let mut entries = Vec::new();
    for member in normalized.split(',') {
        let main = member.split(';').next()?;
        let (key, value) = main.split_once('=')?;
        entries.push(BaggageEntry {
            key: key.to_string(),
            value: percent_decode_lossy(value)?,
        });
    }
    Some(entries)
}

/// Разобрать и вернуть baggage-записи с декодированными значениями.
///
/// Заголовок валидируется целиком по тем же правилам и лимитам, что и в
/// [`validate_baggage`] (4096 байт, 180 членов); невалидный заголовок даёт
/// `None`. Порядок записей сохраняется, дубликаты ключей не удаляются
/// (W3C допускает повторяющиеся ключи). Значения и properties не логируются.
pub fn baggage_iter(header: &str) -> Option<std::vec::IntoIter<BaggageEntry>> {
    parse_baggage_entries(header).map(Vec::into_iter)
}

/// Вернуть декодированное значение первого вхождения `name`.
///
/// Ключ сравнивается точно (ASCII, без нормализации регистра). Для
/// заголовка с дубликатами первое вхождение имеет приоритет; все вхождения
/// доступны через [`baggage_iter`]. Невалидный заголовок даёт `None`.
pub fn baggage_value(header: &str, name: &str) -> Option<String> {
    baggage_iter(header)?
        .find(|entry| entry.key == name)
        .map(|entry| entry.value)
}

/// Необязательное W3C-состояние входящего запроса: `tracestate` и `baggage`.
///
/// Конструктор [`RemoteState::new`] валидирует и нормализует оба заголовка;
/// невалидный заголовок превращается в `None` (игнорируется целиком).
/// Значения baggage/tracestate не попадают в атрибуты и логи — они только
/// сохраняются в [`TraceContext`] для передачи доверенным апстримам.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteState {
    pub(super) tracestate: Option<String>,
    pub(super) baggage: Option<String>,
}

impl RemoteState {
    /// Создать состояние из сырых значений заголовков (каждое — опционально).
    pub fn new(tracestate: Option<&str>, baggage: Option<&str>) -> Self {
        Self {
            tracestate: tracestate.and_then(validate_tracestate),
            baggage: baggage.and_then(validate_baggage),
        }
    }

    pub(super) fn from_validated(tracestate: Option<String>, baggage: Option<String>) -> Self {
        Self {
            tracestate,
            baggage,
        }
    }

    /// Нормализованный tracestate, если он был валиден.
    pub fn tracestate(&self) -> Option<&str> {
        self.tracestate.as_deref()
    }

    /// Нормализованный baggage, если он был валиден.
    pub fn baggage(&self) -> Option<&str> {
        self.baggage.as_deref()
    }

    /// Записи baggage с декодированными значениями в исходном порядке.
    ///
    /// Дубликаты ключей сохраняются (W3C не гарантирует уникальность).
    /// Исходная нормализованная строка с properties остаётся в
    /// [`RemoteState::baggage`] для дальнейшей передачи.
    pub fn baggage_iter(&self) -> std::vec::IntoIter<BaggageEntry> {
        self.baggage
            .as_deref()
            .and_then(parse_baggage_entries)
            .unwrap_or_default()
            .into_iter()
    }

    /// Декодированное значение первого вхождения `name` (точное совпадение
    /// ключа). `None`, если baggage отсутствует или такого ключа нет.
    pub fn baggage_value(&self, name: &str) -> Option<String> {
        self.baggage_iter()
            .find(|entry| entry.key == name)
            .map(|entry| entry.value)
    }

    /// Оба заголовка отсутствуют или были невалидны.
    pub fn is_empty(&self) -> bool {
        self.tracestate.is_none() && self.baggage.is_none()
    }
}
