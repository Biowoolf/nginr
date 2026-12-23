//! Вычисление `map`, `geo` и `split_clients`: модель правил и ленивое
//! вычисление значений по имени переменной из `Req::get`.

use std::net::{IpAddr, Ipv4Addr};

use hyper::HeaderMap;

use crate::access::Net;

use super::runtime::{forwarded_tokens, Req};
use super::script::write_captures;
use super::template::Template;

#[derive(Debug, Clone)]
pub struct Map {
    pub source: String,
    pub dest: String,
    pub default: Template,
    /// Точные строковые ключи в нижнем регистре (nginx сравнивает строки без
    /// учёта регистра независимо от `hostnames`).
    pub exact: Vec<(String, Template)>,
    /// Маски `*.example.com`, в виде домена `example.com`; leading-dot
    /// сокращение `.example.com` дополнительно совпадает с самим доменом
    /// (`apex`). Все домены в нижнем регистре.
    pub prefix_masks: Vec<MapPrefixMask>,
    /// Маски `example.*`, в виде `example` (нижний регистр).
    pub suffix_masks: Vec<(String, Template)>,
    pub regexes: Vec<MapRegex>,
    pub hostnames: bool,
    pub volatile: bool,
}

#[derive(Debug, Clone)]
pub struct MapPrefixMask {
    pub domain: String,
    /// `.example.com` совпадает также с `example.com`; `*.example.com` — нет.
    pub apex: bool,
    pub value: Template,
}

#[derive(Debug, Clone)]
pub struct MapRegex {
    pub pattern: regex::Regex,
    pub value: Template,
}

#[derive(Debug, Clone)]
pub struct Geo {
    pub source: String,
    pub dest: String,
    pub default: Template,
    pub rules: Vec<(Net, Template)>,
    /// Диапазоны `IP-IP` (только IPv4, как в nginx), отсортированы и не
    /// пересекаются. Только для `ranges;`.
    pub ranges: Vec<GeoRange>,
    pub ranges_mode: bool,
    pub volatile: bool,
    /// Доверенные прокси `geo ... proxy`. Пустой список — адрес клиента как есть.
    pub proxies: Vec<Net>,
    /// `geo ... proxy_recursive`: идти по X-Forwarded-For справа налево.
    pub proxy_recursive: bool,
}

#[derive(Debug, Clone)]
pub struct GeoRange {
    pub start: Ipv4Addr,
    pub end: Ipv4Addr,
    pub value: Template,
}

#[derive(Debug, Clone)]
pub struct Split {
    pub key: Template,
    pub dest: String,
    pub arms: Vec<SplitArm>,
}

#[derive(Debug, Clone)]
pub struct SplitArm {
    /// Доля в сотых процента (50% = 5000). `None` — остаток.
    pub share: Option<u32>,
    pub value: Template,
}

/// Результат выбора значения `map`. Regex-ветка несёт захваты, которые
/// действуют только при раскрытии значения этого правила.
pub(crate) struct MapSelection<'a> {
    pub value: &'a Template,
    /// Присутствуют только для совпавшего regex-правила. Раскрытие значения
    /// с ними временно заменяет захваты переменных.
    pub captures: Option<[String; 9]>,
}

/// Общий для HTTP и stream выбор правила `map`: точное совпадение (без учёта
/// регистра), самая длинная маска `*.domain`, самая длинная маска `domain.*`,
/// первое regex-правило, default. Снимает одну завершающую точку при
/// `hostnames`, но не порт и не другие символы.
pub(crate) fn select_map<'a>(map: &'a Map, source: &str) -> MapSelection<'a> {
    let mut source = source.to_string();
    if map.hostnames && source.ends_with('.') {
        source.pop();
    }
    let lower = source.to_ascii_lowercase();
    if let Some((_, value)) = map.exact.iter().find(|(key, _)| key == &lower) {
        return MapSelection {
            value,
            captures: None,
        };
    }
    let mut best_prefix: Option<&MapPrefixMask> = None;
    for mask in &map.prefix_masks {
        let matched = if lower == mask.domain {
            mask.apex
        } else {
            lower.len() > mask.domain.len() + 1
                && lower.ends_with(mask.domain.as_str())
                && lower.as_bytes()[lower.len() - mask.domain.len() - 1] == b'.'
        };
        if matched && best_prefix.is_none_or(|best| mask.domain.len() > best.domain.len()) {
            best_prefix = Some(mask);
        }
    }
    if let Some(mask) = best_prefix {
        return MapSelection {
            value: &mask.value,
            captures: None,
        };
    }
    let mut best_suffix: Option<(&str, &Template)> = None;
    for (domain, value) in &map.suffix_masks {
        let matched = lower.len() > domain.len()
            && lower.starts_with(domain.as_str())
            && lower.as_bytes()[domain.len()] == b'.';
        if matched && best_suffix.is_none_or(|(best, _)| domain.len() > best.len()) {
            best_suffix = Some((domain.as_str(), value));
        }
    }
    if let Some((_, value)) = best_suffix {
        return MapSelection {
            value,
            captures: None,
        };
    }
    if !source.is_empty() {
        for item in &map.regexes {
            if let Some(caps) = item.pattern.captures(&source) {
                let mut captures = std::array::from_fn(|_| String::new());
                write_captures(&mut captures, &caps);
                return MapSelection {
                    value: &item.value,
                    captures: Some(captures),
                };
            }
        }
    }
    MapSelection {
        value: &map.default,
        captures: None,
    }
}

/// Общий для HTTP и stream выбор значения `geo`: самый длинный CIDR
/// (последнее правило при равной длине), либо диапазон IPv4 в `ranges;`.
/// IPv4-mapped IPv6 разворачивается в IPv4; нераспознанный источник и
/// непокрытый адрес дают default.
pub(crate) fn select_geo<'a>(geo: &'a Geo, source: &str) -> &'a Template {
    let Some(ip) = geo_ip(source) else {
        return &geo.default;
    };
    if geo.ranges_mode {
        if let IpAddr::V4(v4) = ip {
            let target = u32::from(v4);
            let at = geo
                .ranges
                .partition_point(|range| u32::from(range.start) <= target);
            if let Some(range) = at.checked_sub(1).and_then(|index| geo.ranges.get(index)) {
                if target <= u32::from(range.end) {
                    return &range.value;
                }
            }
        }
        return &geo.default;
    }
    let mut best: Option<(u8, &Template)> = None;
    for (net, value) in &geo.rules {
        if net.contains(ip) {
            let prefix = match net {
                Net::V4 { prefix, .. } => *prefix,
                Net::V6 { prefix, .. } => *prefix,
            };
            let replace = best
                .as_ref()
                .map(|(have, _)| prefix >= *have)
                .unwrap_or(true);
            if replace {
                best = Some((prefix, value));
            }
        }
    }
    match best {
        Some((_, value)) => value,
        None => &geo.default,
    }
}

/// Общий для HTTP и stream выбор ветки `split_clients`: корзина
/// `crc32(key) % 10000`, затем доли в сотых процента. `*` (`share == None`)
/// забирает остаток. `None` — корзина не попала ни в одну долю (парсер такой
/// блок не принимает: сумма долей равна 100% либо есть `*`).
pub(crate) fn select_split<'a>(split: &'a Split, key: &str) -> Option<&'a Template> {
    let bucket = crc32(key.as_bytes()) % 10_000;
    let mut acc = 0u32;
    for arm in &split.arms {
        match arm.share {
            Some(share) => {
                acc = acc.saturating_add(share);
                if bucket < acc {
                    return Some(&arm.value);
                }
            }
            None => return Some(&arm.value),
        }
    }
    None
}

pub(super) fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for byte in data {
        crc ^= u32::from(*byte);
        for _ in 0..8 {
            let mask = 0u32.wrapping_sub(crc & 1);
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

impl Req<'_> {
    pub(super) fn eval_map(&mut self, index: usize) -> String {
        let map = self.http.maps[index].clone();
        let source = self.get(&map.source);
        let selection = select_map(&map, &source);
        match selection.captures {
            None => self.expand(selection.value).unwrap_or_default(),
            Some(captures) => {
                let saved = self.captures.clone();
                self.captures = captures;
                let value = self.expand(selection.value).unwrap_or_default();
                self.captures = saved;
                value
            }
        }
    }

    pub(super) fn eval_geo(&mut self, index: usize) -> String {
        let geo = self.http.geos[index].clone();
        let source = self.get(&geo.source);
        let source = geo_client_source(&geo, &source, &self.headers);
        let value = select_geo(&geo, &source);
        self.expand(value).unwrap_or_default()
    }

    pub(super) fn eval_split(&mut self, index: usize) -> String {
        let split = self.http.splits[index].clone();
        let key = self.expand(&split.key).unwrap_or_default();
        match select_split(&split, &key) {
            Some(value) => self.expand(value).unwrap_or_default(),
            None => String::new(),
        }
    }
}

/// Адрес клиента для `geo ... proxy`: если исходный адрес входит в
/// доверенные сети, берём клиента из `X-Forwarded-For` (справа налево),
/// как `GeoIp::lookup_addr`. Пустой список прокси, недоверенный источник
/// или отсутствие заголовка оставляют исходную строку.
fn geo_client_source(geo: &Geo, source: &str, headers: &HeaderMap) -> String {
    if geo.proxies.is_empty() {
        return source.to_string();
    }
    let Ok(mut current) = source.parse::<IpAddr>() else {
        return source.to_string();
    };
    if !geo.proxies.iter().any(|net| net.contains(current)) {
        return source.to_string();
    }
    let Some(tokens) = forwarded_tokens(headers) else {
        return source.to_string();
    };
    if tokens.is_empty() {
        return source.to_string();
    }
    for token in tokens.iter().rev() {
        if !geo.proxies.iter().any(|net| net.contains(current)) {
            break;
        }
        let Ok(next) = token.parse::<IpAddr>() else {
            break;
        };
        current = next;
        if !geo.proxy_recursive {
            break;
        }
    }
    current.to_string()
}

/// Адрес для geo: как в nginx, IPv4-mapped IPv6 (`::ffff:a.b.c.d`)
/// разворачивается в IPv4 и для CIDR, и для ranges.
fn geo_ip(source: &str) -> Option<IpAddr> {
    match source.parse::<IpAddr>().ok()? {
        IpAddr::V6(v6) => Some(match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        }),
        ip @ IpAddr::V4(_) => Some(ip),
    }
}
