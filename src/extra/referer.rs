//! Проверка `Referer` по правилам `valid_referers` из ngx_http_referer_module.
//!
//! Повторяет `ngx_http_referer_variable()`: none/blocked/server_names,
//! точные и wildcard-хосты (`*.example.com`, `.example.com`, `example.*`),
//! необязательную URI-часть и регистронезависимые PCRE-совместимые regex.

use super::Referers;

/// Есть ли у location запрет по referer'у.
pub fn referer_blocked(extra: &super::Extra, referer: Option<&str>) -> bool {
    let Some(rules) = &extra.referers else {
        return false;
    };
    !referer_allows(rules, referer)
}

pub(crate) fn referer_allows(rules: &Referers, referer: Option<&str>) -> bool {
    referer_allows_bytes(rules, referer.map(str::as_bytes))
}

/// `$invalid_referer`: пусто, если правила не заданы/не сработали, иначе "1".
pub(crate) fn referer_invalid(rules: Option<&Referers>, referer: Option<&[u8]>) -> bool {
    match rules {
        Some(rules) => !referer_allows_bytes(rules, referer),
        None => false,
    }
}

pub(crate) fn referer_allows_bytes(rules: &Referers, raw: Option<&[u8]>) -> bool {
    // nginx: пустой набор (нет ни hash, ни regex) сразу считается valid.
    if !rules.has_rules() {
        return true;
    }

    let Some(raw) = raw else {
        return rules.none;
    };

    // nginx требует длину не меньше "http://i.ru"; более короткие значения
    // (даже начинающиеся с http://) попадают в ветку blocked.
    let mut scheme_ok = false;
    let mut rest = raw;
    if raw.len() >= "http://i.ru".len() {
        if starts_with_ignore_case(raw, b"http://") {
            rest = &raw[7..];
            scheme_ok = true;
        } else if starts_with_ignore_case(raw, b"https://") {
            rest = &raw[8..];
            scheme_ok = true;
        }
    }
    if !scheme_ok {
        return rules.blocked;
    }

    let host_end = rest
        .iter()
        .position(|&byte| byte == b'/' || byte == b':')
        .unwrap_or(rest.len());
    if host_end > 256 {
        return false;
    }
    let host = String::from_utf8_lossy(&rest[..host_end]).to_ascii_lowercase();

    // Хеш nginx ищет exact -> head-wildcard -> tail-wildcard. Для wildcard
    // берём самый длинный (самый специфичный) подходящий шаблон.
    for kind in 0..3u8 {
        let mut best: Option<(&str, Option<&str>)> = None;
        let explicit = rules.hosts.iter().filter_map(|item| {
            (host_kind(&item.pattern) == kind)
                .then_some((item.pattern.as_str(), item.path.as_deref()))
        });
        let names = rules
            .server_names_values
            .iter()
            .filter_map(|name| (host_kind(name) == kind).then_some((name.as_str(), None)));
        for (pattern, path) in explicit.chain(names) {
            if !host_matches(pattern, &host) {
                continue;
            }
            let better = match best {
                None => true,
                Some((current, _)) => pattern.len() > current.len(),
            };
            if better {
                best = Some((pattern, path));
            }
        }
        if let Some((_, path)) = best {
            return match path {
                None => true,
                Some(path) => match rest.iter().position(|&byte| byte == b'/') {
                    Some(at) => rest[at..].starts_with(path.as_bytes()),
                    None => false,
                },
            };
        }
    }

    // PCRE в nginx компилируется с NGX_REGEX_CASELESS и ищется в referer'е
    // без схемы (то есть в rest).
    rules
        .regex
        .iter()
        .any(|pattern| pattern.compiled.is_match(rest))
}

fn starts_with_ignore_case(raw: &[u8], prefix: &[u8]) -> bool {
    raw.len() >= prefix.len() && raw[..prefix.len()].eq_ignore_ascii_case(prefix)
}

/// 0 — exact, 1 — wildcard слева (`.example.com` / `*.example.com`),
/// 2 — wildcard справа (`example.*`).
fn host_kind(pattern: &str) -> u8 {
    if pattern.len() > 1 && (pattern.starts_with("*.") || pattern.starts_with('.')) {
        1
    } else if pattern.ends_with(".*") {
        2
    } else {
        0
    }
}

fn host_matches(pattern: &str, host: &str) -> bool {
    if pattern.starts_with("*.") {
        // "*.example.com" соответствует только поддоменам, не example.com.
        let suffix = &pattern[1..];
        return host.len() > suffix.len() && host.ends_with(suffix);
    }
    if pattern.len() > 1 && pattern.starts_with('.') {
        // ".example.com" соответствует и example.com, и *.example.com.
        return host == &pattern[1..] || host.ends_with(pattern);
    }
    if let Some(prefix) = pattern.strip_suffix(".*") {
        // "example.*" требует хотя бы одну метку после точки.
        return host.len() > prefix.len() + 1
            && host.starts_with(prefix)
            && host.as_bytes()[prefix.len()] == b'.';
    }
    host == pattern
}
