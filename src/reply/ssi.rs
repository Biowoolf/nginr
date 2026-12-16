use crate::config::BodyEdit;

use super::files::{locate_ssi_file, locate_uri, read_capped};
use super::util::find_bytes;

#[derive(Default)]
pub(super) struct SsiStats {
    pub(super) directives: usize,
    pub(super) includes: usize,
    pub(super) misses: usize,
}

enum SsiInclude {
    NotInclude,
    Miss,
    Hit(Vec<u8>),
}

enum SsiAttr {
    Missing,
    Value(String),
    TooLong,
}

pub(super) async fn ssi_bytes(body: &[u8], edit: &BodyEdit, max_body: u64) -> (Vec<u8>, SsiStats) {
    let mut stats = SsiStats::default();
    let mut out = Vec::with_capacity(body.len());
    let mut rest = body;
    while let Some(pos) = find_bytes(rest, b"<!--#") {
        out.extend_from_slice(&rest[..pos]);
        let after = &rest[pos + 5..];
        let Some(end) = find_bytes(after, b"-->") else {
            out.extend_from_slice(&rest[pos..]);
            return (out, stats);
        };
        stats.directives += 1;
        match ssi_include(&after[..end], edit, max_body).await {
            SsiInclude::Hit(bytes) => {
                stats.includes += 1;
                out.extend_from_slice(&bytes);
            }
            SsiInclude::Miss => stats.misses += 1,
            SsiInclude::NotInclude => {}
        };
        rest = &after[end + 3..];
    }
    out.extend_from_slice(rest);
    (out, stats)
}

async fn ssi_include(inner: &[u8], edit: &BodyEdit, max_body: u64) -> SsiInclude {
    let Some(text) = std::str::from_utf8(inner).ok().map(str::trim) else {
        return SsiInclude::NotInclude;
    };
    let Some(cmd) = text.split_whitespace().next() else {
        return SsiInclude::NotInclude;
    };
    if cmd != "include" {
        return SsiInclude::NotInclude;
    }
    let rest = text[cmd.len()..].trim();
    let limit = edit.ssi_value_length;
    let file = ssi_attr(rest, "file", limit);
    let virtual_file = ssi_attr(rest, "virtual", limit);
    // nginx `ngx_http_ssi_parse`: значение параметра длиннее value_len — это
    // ошибка разбора всей SSI-команды; она не исполняется (не обрезается).
    // Остальные допустимые параметры include тоже проверяются.
    let mut too_long = matches!(file, SsiAttr::TooLong) || matches!(virtual_file, SsiAttr::TooLong);
    for name in ["wait", "set", "stub"] {
        too_long |= matches!(ssi_attr(rest, name, limit), SsiAttr::TooLong);
    }
    if too_long {
        return SsiInclude::Miss;
    }
    let Some((spec, virtual_path)) = (match (file, virtual_file) {
        (SsiAttr::Value(value), _) => Some((value, false)),
        (SsiAttr::Missing, SsiAttr::Value(value)) => Some((value, true)),
        _ => None,
    }) else {
        return SsiInclude::Miss;
    };
    let Some(jail) = edit.jail.as_ref() else {
        return SsiInclude::Miss;
    };
    let path = if virtual_path {
        if !spec.starts_with('/') {
            return SsiInclude::Miss;
        }
        match locate_uri(jail, &spec).await {
            Some(path) => path,
            None => return SsiInclude::Miss,
        }
    } else {
        match locate_ssi_file(jail, &edit.doc_uri, &spec).await {
            Some(path) => path,
            None => return SsiInclude::Miss,
        }
    };
    match read_capped(&path, max_body).await {
        Some(bytes) => SsiInclude::Hit(bytes),
        None => SsiInclude::Miss,
    }
}

fn ssi_attr(rest: &str, name: &str, limit: usize) -> SsiAttr {
    let key = name.as_bytes();
    let bytes = rest.as_bytes();
    let mut index = 0;
    while index + key.len() < bytes.len() {
        let boundary = index == 0 || bytes[index - 1].is_ascii_whitespace();
        if boundary
            && bytes[index..].starts_with(key)
            && bytes.get(index + key.len()) == Some(&b'=')
        {
            return attr_value(&rest[index + key.len() + 1..], limit);
        }
        index += 1;
    }
    SsiAttr::Missing
}

fn attr_value(rest: &str, limit: usize) -> SsiAttr {
    let rest = rest.trim_start();
    let Some(&quote) = rest.as_bytes().first() else {
        return SsiAttr::Missing;
    };
    if quote == b'"' || quote == b'\'' {
        let body = &rest[1..];
        let mut value = String::new();
        let mut index = 0;
        while index < body.len() {
            let ch = body[index..].chars().next().unwrap();
            if ch == quote as char {
                return SsiAttr::Value(value);
            }
            // В кавычках nginx после `\` берёт следующий символ буквально;
            // сам обратный слэш в значение и в его длину не входит.
            let (decoded, next) = if ch == '\\' {
                let after = index + 1;
                if after >= body.len() {
                    return SsiAttr::Missing;
                }
                let escaped = body[after..].chars().next().unwrap();
                (escaped, after + escaped.len_utf8())
            } else {
                (ch, index + ch.len_utf8())
            };
            if value.len() + decoded.len_utf8() > limit {
                return SsiAttr::TooLong;
            }
            value.push(decoded);
            index = next;
        }
        SsiAttr::Missing
    } else {
        let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
        if end == 0 {
            SsiAttr::Missing
        } else if end > limit {
            SsiAttr::TooLong
        } else {
            SsiAttr::Value(rest[..end].to_string())
        }
    }
}
