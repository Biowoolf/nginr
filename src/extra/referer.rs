//! Проверка `Referer` по правилам `valid_referers`/`referer_hash_bucket_size`.

use super::{Extra, Referers};

/// Нет совпадения — файл читать нельзя.
pub fn referer_blocked(extra: &Extra, referer: Option<&str>, host: Option<&str>) -> bool {
    let Some(rules) = &extra.referers else {
        return false;
    };
    !referer_allows(rules, referer, host)
}

pub(crate) fn referer_allows(rules: &Referers, referer: Option<&str>, host: Option<&str>) -> bool {
    let Some(raw) = referer else {
        return rules.none;
    };
    let Some(seen) = referer_host(raw) else {
        return rules.blocked;
    };
    if rules.server_names {
        if let Some(host) = host {
            if host.eq_ignore_ascii_case(&seen) {
                return true;
            }
        }
    }
    if rules.exact.iter().any(|item| item == &seen) {
        return true;
    }
    rules.suffix.iter().any(|suffix| host_suffix(&seen, suffix))
}

fn host_suffix(host: &str, suffix: &str) -> bool {
    host == suffix
        || host
            .strip_suffix(suffix)
            .is_some_and(|rest| rest.ends_with('.'))
}

fn referer_host(raw: &str) -> Option<String> {
    let (scheme, after) = raw.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let hostport = after.split(['/', '?', '#']).next().unwrap_or("");
    let hostport = hostport
        .rsplit_once('@')
        .map(|(_, host)| host)
        .unwrap_or(hostport);
    let host = if let Some(rest) = hostport.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        hostport
            .split_once(':')
            .map(|(host, _)| host)
            .unwrap_or(hostport)
    };
    let host = host.trim();
    if host.is_empty() {
        None
    } else {
        Some(host.to_ascii_lowercase())
    }
}
