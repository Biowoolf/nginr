//! Браузерные правила `modern_browser`/`ancient_browser` (ngx_http_browser_module).
//!
//! Повторяет маски и разбор версий из открытого nginx: поддерживаются только
//! встроенные маски `opera`, `msie`, `gecko`, `safari`, `konqueror`.

/// Встроенная маска браузера. Порядок вариантов совпадает с порядком в
/// `ngx_http_modern_browser_masks` (Opera проверяется первой).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserName {
    Opera,
    Msie,
    Gecko,
    Safari,
    Konqueror,
}

impl BrowserName {
    pub fn parse(name: &str) -> Option<Self> {
        if name.eq_ignore_ascii_case("opera") {
            Some(Self::Opera)
        } else if name.eq_ignore_ascii_case("msie") {
            Some(Self::Msie)
        } else if name.eq_ignore_ascii_case("gecko") {
            Some(Self::Gecko)
        } else if name.eq_ignore_ascii_case("safari") {
            Some(Self::Safari)
        } else if name.eq_ignore_ascii_case("konqueror") {
            Some(Self::Konqueror)
        } else {
            None
        }
    }

    /// Слот сортировки: Opera должна проверяться раньше MSIE (UA IE+Opera
    /// содержит обе строки).
    pub fn slot(self) -> u8 {
        match self {
            Self::Opera => 0,
            Self::Msie => 1,
            Self::Gecko => 2,
            Self::Safari => 3,
            Self::Konqueror => 4,
        }
    }

    /// `(skip, name, add)` из таблицы масок nginx.
    fn mask(self) -> (usize, &'static str, usize) {
        match self {
            Self::Opera => (0, "Opera", "Opera ".len()),
            Self::Msie => ("Mozilla/4.0 (compatible; ".len(), "MSIE ", "MSIE ".len()),
            Self::Gecko => ("Mozilla/5.0 (".len(), "rv:", "rv:".len()),
            Self::Safari => ("Mozilla/5.0 (".len(), "Safari/", "Safari/".len()),
            Self::Konqueror => (
                "Mozilla/5.0 (compatible; ".len(),
                "Konqueror/",
                "Konqueror/".len(),
            ),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ModernBrowser {
    pub browser: BrowserName,
    /// Версия в формате nginx: X*1_000_000 + X*10_000 + X*100 + X.
    pub version: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BrowserClass {
    Modern,
    Ancient,
}

/// Итоговая (уже с учётом наследования) конфигурация модуля browser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Browser {
    pub modern: Vec<ModernBrowser>,
    pub modern_unlisted: bool,
    pub ancient: Vec<String>,
    pub netscape4: bool,
    pub modern_value: String,
    pub ancient_value: String,
}

impl Default for Browser {
    fn default() -> Self {
        Self {
            modern: Vec::new(),
            modern_unlisted: false,
            ancient: Vec::new(),
            netscape4: false,
            modern_value: "1".to_string(),
            ancient_value: "1".to_string(),
        }
    }
}

impl Browser {
    /// Классификация User-Agent по алгоритму `ngx_http_browser()`.
    pub fn class(&self, ua: Option<&[u8]>) -> BrowserClass {
        let Some(ua) = ua else {
            return if self.modern_unlisted {
                BrowserClass::Modern
            } else {
                BrowserClass::Ancient
            };
        };

        if !self.modern.is_empty() {
            for entry in &self.modern {
                let (skip, marker, add) = entry.browser.mask();
                if skip >= ua.len() {
                    continue;
                }
                let Some(found) = find_bytes(&ua[skip..], marker.as_bytes()) else {
                    continue;
                };
                let at = skip + found + add;
                if at >= ua.len() {
                    continue;
                }
                let version = parse_version(&ua[at..]);
                return if version >= entry.version {
                    BrowserClass::Modern
                } else {
                    BrowserClass::Ancient
                };
            }
            if !self.modern_unlisted {
                return BrowserClass::Ancient;
            }
        }

        if self.netscape4
            && ua.len() > "Mozilla/4.72 ".len() - 1
            && ua.starts_with(b"Mozilla/")
            && ua[8] > b'0'
            && ua[8] < b'5'
        {
            return BrowserClass::Ancient;
        }

        for ancient in &self.ancient {
            if ua.len() >= ancient.len() && find_bytes(ua, ancient.as_bytes()).is_some() {
                return BrowserClass::Ancient;
            }
        }

        if self.modern_unlisted {
            BrowserClass::Modern
        } else {
            BrowserClass::Ancient
        }
    }

    pub fn modern_browser(&self, ua: Option<&[u8]>) -> &str {
        if self.class(ua) == BrowserClass::Modern {
            &self.modern_value
        } else {
            ""
        }
    }

    pub fn ancient_browser(&self, ua: Option<&[u8]>) -> &str {
        if self.class(ua) == BrowserClass::Ancient {
            &self.ancient_value
        } else {
            ""
        }
    }
}

/// Локальные (только текущего уровня) директивы browser-модуля.
#[derive(Debug, Clone, Default)]
pub struct BrowserDraft {
    pub modern: Vec<ModernBrowser>,
    pub modern_unlisted: bool,
    pub modern_set: bool,
    pub ancient: Vec<String>,
    pub netscape4: bool,
    pub ancient_set: bool,
    pub modern_value: Option<String>,
    pub ancient_value: Option<String>,
}

impl BrowserDraft {
    /// Слияние по правилам `ngx_http_browser_merge_conf`: собственный
    /// `modern_browser` заменяет весь унаследованный modern-набор, а при
    /// отсутствии Opera в нём она добавляется с недостижимой версией.
    /// `ancient_browser` аналогично заменяет ancient-набор, значения
    /// наследуются по отдельности и по умолчанию равны "1".
    pub fn resolve(&self, inherited: &Browser) -> Browser {
        let mut out = inherited.clone();
        if self.modern_set {
            out.modern = self.modern.clone();
            out.modern_unlisted = self.modern_unlisted;
            if !out.modern.is_empty()
                && !out
                    .modern
                    .iter()
                    .any(|entry| entry.browser == BrowserName::Opera)
            {
                out.modern.push(ModernBrowser {
                    browser: BrowserName::Opera,
                    version: 4_001_000_000,
                });
            }
            out.modern.sort_by_key(|entry| entry.browser.slot());
        }
        if self.ancient_set {
            out.ancient = self.ancient.clone();
            out.netscape4 = self.netscape4;
        }
        if let Some(value) = &self.modern_value {
            out.modern_value = value.clone();
        }
        if let Some(value) = &self.ancient_value {
            out.ancient_value = value.clone();
        }
        out
    }
}

/// `$msie` из ngx_http_process_user_agent(): строка "MSIE " с хотя бы одним
/// байтом после неё и без "Opera" в UA.
pub fn msie_browser(ua: Option<&[u8]>) -> bool {
    let Some(ua) = ua else {
        return false;
    };
    let Some(pos) = find_bytes(ua, b"MSIE ") else {
        return false;
    };
    if pos + 7 >= ua.len() {
        return false;
    }
    find_bytes(ua, b"Opera").is_none()
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    if haystack.len() < needle.len() {
        return None;
    }
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

fn parse_version(rest: &[u8]) -> u64 {
    let (mut version, mut current, mut scale) = (0u64, 0u64, 1_000_000u64);
    for &byte in rest {
        if byte.is_ascii_digit() {
            current = current
                .saturating_mul(10)
                .saturating_add(u64::from(byte - b'0'));
            continue;
        }
        if byte == b'.' {
            version = version.saturating_add(current.saturating_mul(scale));
            current = 0;
            scale /= 100;
            continue;
        }
        break;
    }
    version.saturating_add(current.saturating_mul(scale))
}

/// Разбор аргумента `modern_browser`: только цифры и точки. Значение
/// складывается так же, как в `ngx_http_modern_browser()`.
pub fn parse_version_arg(text: &str) -> Option<u64> {
    if !text
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return None;
    }
    Some(parse_version(text.as_bytes()))
}
