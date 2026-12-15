//! Общие декодеры и доступ к аргументам, заголовкам и cookie запроса.

use hyper::HeaderMap;

use super::MAX_EXPAND;

pub(super) fn percent_decode(input: &str) -> Result<String, ()> {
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

pub(super) fn arg_value(args: &str, name: &str) -> String {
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

pub(super) fn header_value(headers: &HeaderMap, name: &str) -> String {
    // nginx: имя заголовка сравнивается с суффиксом переменной после
    // lower-case и замены '-' → '_' (ngx_http_unknown_header_match). Поэтому
    // `$http_x_private` находит и `X-Private`, и (при underscores_in_headers)
    // `X_Private`.
    let wanted: Vec<u8> = name
        .bytes()
        .map(|byte| {
            if byte == b'-' {
                b'_'
            } else {
                byte.to_ascii_lowercase()
            }
        })
        .collect();
    let mut out = String::new();
    for (key, value) in headers.iter() {
        let matches = key.as_str().len() == wanted.len()
            && key.as_str().bytes().zip(wanted.iter()).all(|(byte, want)| {
                (if byte == b'-' {
                    b'_'
                } else {
                    byte.to_ascii_lowercase()
                }) == *want
            });
        if !matches {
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
pub(super) fn cookie_value(headers: &HeaderMap, name: &str) -> String {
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
