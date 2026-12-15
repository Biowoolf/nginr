//! Вычисление `map`, `geo` и `split_clients`: модель правил и ленивое
//! вычисление значений по имени переменной из `Req::get`.

use std::net::IpAddr;

use crate::access::Net;

use super::runtime::Req;
use super::script::write_captures;
use super::template::Template;

#[derive(Debug, Clone)]
pub struct Map {
    pub source: String,
    pub dest: String,
    pub default: Template,
    pub exact: Vec<(String, Template)>,
    pub regexes: Vec<MapRegex>,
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
        if let Some((_, value)) = map.exact.iter().find(|(key, _)| key == &source) {
            return self.expand(value).unwrap_or_default();
        }
        let saved = self.captures.clone();
        for item in &map.regexes {
            if let Some(caps) = item.pattern.captures(&source) {
                write_captures(&mut self.captures, &caps);
                let value = self.expand(&item.value).unwrap_or_default();
                self.captures = saved;
                return value;
            }
        }
        self.captures = saved;
        self.expand(&map.default).unwrap_or_default()
    }

    pub(super) fn eval_geo(&mut self, index: usize) -> String {
        let geo = self.http.geos[index].clone();
        let source = self.get(&geo.source);
        let Ok(ip) = source.parse::<IpAddr>() else {
            return self.expand(&geo.default).unwrap_or_default();
        };
        let mut best: Option<(u8, Template)> = None;
        for (net, value) in &geo.rules {
            if net.contains(ip) {
                let prefix = match net {
                    Net::V4 { prefix, .. } => *prefix,
                    Net::V6 { prefix, .. } => *prefix,
                };
                let replace = best
                    .as_ref()
                    .map(|(have, _)| prefix > *have)
                    .unwrap_or(true);
                if replace {
                    best = Some((prefix, value.clone()));
                }
            }
        }
        match best {
            Some((_, value)) => self.expand(&value).unwrap_or_default(),
            None => self.expand(&geo.default).unwrap_or_default(),
        }
    }

    pub(super) fn eval_split(&mut self, index: usize) -> String {
        let split = self.http.splits[index].clone();
        let key = self.expand(&split.key).unwrap_or_default();
        let bucket = crc32(key.as_bytes()) % 10_000;
        let mut acc = 0u32;
        for arm in &split.arms {
            match arm.share {
                Some(share) => {
                    acc = acc.saturating_add(share);
                    if bucket < acc {
                        return self.expand(&arm.value).unwrap_or_default();
                    }
                }
                None => return self.expand(&arm.value).unwrap_or_default(),
            }
        }
        String::new()
    }
}
