//! Runtime запроса: `HttpVars`, `Req`, request/response builtins, `secure_link`
//! и `fastcgi`-политики, `$document_root`/`$request_filename`.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use hyper::{header, HeaderMap};
use serde::Deserialize;

use crate::config::{FileBase, LocationKind};
use crate::extra::{Browser, Extra, Referers, SecureLink};

use super::eval::{Geo, Map, Split};
use super::helpers::{arg_value, cookie_value, header_value};
use super::log::{log_time_local, remote_user, AccessValues};
use super::script::HeaderAdd;
use super::template::{Piece, Template};
use super::MAX_DEPTH;
use super::MAX_EXPAND;

#[derive(Clone, Default)]
pub struct HttpVars {
    pub maps: Vec<Map>,
    pub geos: Vec<Geo>,
    pub splits: Vec<Split>,
    pub geoip: GeoIp,
    pub otel: crate::otel::OtelGlobal,
}

impl std::fmt::Debug for HttpVars {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("HttpVars")
            .field("maps", &self.maps.len())
            .field("geos", &self.geos.len())
            .field("splits", &self.splits.len())
            .field("geoip", &self.geoip)
            .field("otel", &self.otel)
            .finish()
    }
}

/// Локальные базы MaxMind. Адрес, которого нет в файле, даёт пустую строку.
#[derive(Clone, Default)]
pub struct GeoIp {
    country: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    city: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    org: Option<Arc<maxminddb::Reader<Vec<u8>>>>,
    proxies: Vec<crate::access::Net>,
    proxy_recursive: bool,
}

impl std::fmt::Debug for GeoIp {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("GeoIp")
            .field("country", &self.country.is_some())
            .field("city", &self.city.is_some())
            .field("org", &self.org.is_some())
            .finish()
    }
}

impl GeoIp {
    pub(crate) fn install_country(&mut self, path: &std::path::Path) -> Result<(), ()> {
        self.country = Some(Arc::new(
            maxminddb::Reader::open_readfile(path).map_err(|_| ())?,
        ));
        Ok(())
    }

    pub(crate) fn install_city(&mut self, path: &std::path::Path) -> Result<(), ()> {
        self.city = Some(Arc::new(
            maxminddb::Reader::open_readfile(path).map_err(|_| ())?,
        ));
        Ok(())
    }

    pub(crate) fn install_org(&mut self, path: &std::path::Path) -> Result<(), ()> {
        self.org = Some(Arc::new(
            maxminddb::Reader::open_readfile(path).map_err(|_| ())?,
        ));
        Ok(())
    }

    pub(crate) fn set_proxies(&mut self, proxies: Vec<crate::access::Net>, recursive: bool) {
        self.proxies = proxies;
        self.proxy_recursive = recursive;
    }

    pub(crate) fn country_installed(&self) -> bool {
        self.country.is_some()
    }

    pub(crate) fn city_installed(&self) -> bool {
        self.city.is_some()
    }

    pub(crate) fn org_installed(&self) -> bool {
        self.org.is_some()
    }

    pub(crate) fn lookup_addr(&self, remote: &str, headers: &HeaderMap) -> String {
        let Ok(mut current) = remote.parse::<IpAddr>() else {
            return remote.to_string();
        };
        if self.proxies.is_empty() || !self.trusted(current) {
            return remote.to_string();
        }
        let Some(tokens) = forwarded_tokens(headers) else {
            return remote.to_string();
        };
        if tokens.is_empty() {
            return remote.to_string();
        }
        for token in tokens.iter().rev() {
            if !self.trusted(current) {
                break;
            }
            let Ok(next) = token.parse::<IpAddr>() else {
                break;
            };
            current = next;
            if !self.proxy_recursive {
                break;
            }
        }
        current.to_string()
    }

    fn trusted(&self, addr: IpAddr) -> bool {
        self.proxies.iter().any(|net| net.contains(addr))
    }

    pub(crate) fn country_code(&self, addr: &str) -> String {
        let Some(reader) = &self.country else {
            return String::new();
        };
        lookup_field(reader, addr, |row: CountryRow| {
            row.country.and_then(|item| item.iso_code)
        })
    }

    pub(crate) fn city_name(&self, addr: &str) -> String {
        let Some(reader) = &self.city else {
            return String::new();
        };
        lookup_field(reader, addr, |row: CityRow| {
            row.city
                .and_then(|item| item.names)
                .and_then(|names| names.en)
        })
    }

    pub(crate) fn country_code3(&self, addr: &str) -> String {
        iso3(&self.country_code(addr))
    }

    pub(crate) fn country_name(&self, addr: &str) -> String {
        let Some(reader) = &self.country else {
            return String::new();
        };
        lookup_field(reader, addr, |row: CountryNameRow| {
            row.country
                .and_then(|item| item.names)
                .and_then(|names| names.en)
        })
    }

    pub(crate) fn city_country_code(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.country.and_then(|item| item.iso_code)
        })
    }

    pub(crate) fn city_country_code3(&self, addr: &str) -> String {
        iso3(&self.city_country_code(addr))
    }

    pub(crate) fn city_country_name(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.country
                .and_then(|item| item.names)
                .and_then(|names| names.en)
        })
    }

    pub(crate) fn city_continent_code(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.continent.and_then(|item| item.code)
        })
    }

    pub(crate) fn city_region(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.subdivisions
                .and_then(|items| items.into_iter().next())
                .and_then(|item| item.iso_code)
        })
    }

    pub(crate) fn city_region_name(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.subdivisions
                .and_then(|items| items.into_iter().next())
                .and_then(|item| item.names)
                .and_then(|names| names.en)
        })
    }

    pub(crate) fn city_postal(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| row.postal.and_then(|item| item.code))
    }

    pub(crate) fn city_latitude(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.location
                .and_then(|item| item.latitude)
                .map(|value| value.to_string())
        })
    }

    pub(crate) fn city_longitude(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.location
                .and_then(|item| item.longitude)
                .map(|value| value.to_string())
        })
    }

    pub(crate) fn city_dma(&self, addr: &str) -> String {
        self.city_lookup(addr, |row: CityFull| {
            row.location
                .and_then(|item| item.metro_code)
                .map(|value| value.to_string())
        })
    }

    pub(crate) fn city_area(&self, _addr: &str) -> String {
        String::new()
    }

    fn city_lookup<F>(&self, addr: &str, pick: F) -> String
    where
        F: FnOnce(CityFull) -> Option<String>,
    {
        let Some(reader) = &self.city else {
            return String::new();
        };
        lookup_field(reader, addr, pick)
    }

    pub(crate) fn org_name(&self, addr: &str) -> String {
        let Some(reader) = &self.org else {
            return String::new();
        };
        lookup_field(reader, addr, |row: OrgRow| {
            [
                row.autonomous_system_organization,
                row.isp,
                row.organization,
                row.domain,
            ]
            .into_iter()
            .flatten()
            .find(|value| !value.is_empty())
        })
    }
}

#[derive(Deserialize)]
struct CountryRow {
    #[serde(default)]
    country: Option<CountryIso>,
}

#[derive(Deserialize)]
struct CountryNameRow {
    #[serde(default)]
    country: Option<CountryNamed>,
}

#[derive(Deserialize)]
struct CountryIso {
    #[serde(default)]
    iso_code: Option<String>,
}

#[derive(Deserialize)]
struct CountryNamed {
    #[serde(default)]
    iso_code: Option<String>,
    #[serde(default)]
    names: Option<CityNames>,
}

#[derive(Deserialize)]
struct CityFull {
    #[serde(default)]
    #[allow(dead_code)]
    city: Option<CityBody>,
    #[serde(default)]
    country: Option<CountryNamed>,
    #[serde(default)]
    continent: Option<ContinentCode>,
    #[serde(default)]
    subdivisions: Option<Vec<Subdivision>>,
    #[serde(default)]
    postal: Option<PostalCode>,
    #[serde(default)]
    location: Option<CityLocation>,
}

#[derive(Deserialize)]
struct ContinentCode {
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
struct Subdivision {
    #[serde(default)]
    iso_code: Option<String>,
    #[serde(default)]
    names: Option<CityNames>,
}

#[derive(Deserialize)]
struct PostalCode {
    #[serde(default)]
    code: Option<String>,
}

#[derive(Deserialize)]
struct CityLocation {
    #[serde(default)]
    latitude: Option<f64>,
    #[serde(default)]
    longitude: Option<f64>,
    #[serde(default)]
    metro_code: Option<u16>,
}

fn iso3(code: &str) -> String {
    match code {
        "AD" => "AND",
        "AE" => "ARE",
        "AF" => "AFG",
        "AG" => "ATG",
        "AI" => "AIA",
        "AL" => "ALB",
        "AM" => "ARM",
        "AO" => "AGO",
        "AQ" => "ATA",
        "AR" => "ARG",
        "AS" => "ASM",
        "AT" => "AUT",
        "AU" => "AUS",
        "AW" => "ABW",
        "AX" => "ALA",
        "AZ" => "AZE",
        "BA" => "BIH",
        "BB" => "BRB",
        "BD" => "BGD",
        "BE" => "BEL",
        "BF" => "BFA",
        "BG" => "BGR",
        "BH" => "BHR",
        "BI" => "BDI",
        "BJ" => "BEN",
        "BL" => "BLM",
        "BM" => "BMU",
        "BN" => "BRN",
        "BO" => "BOL",
        "BQ" => "BES",
        "BR" => "BRA",
        "BS" => "BHS",
        "BT" => "BTN",
        "BV" => "BVT",
        "BW" => "BWA",
        "BY" => "BLR",
        "BZ" => "BLZ",
        "CA" => "CAN",
        "CC" => "CCK",
        "CD" => "COD",
        "CF" => "CAF",
        "CG" => "COG",
        "CH" => "CHE",
        "CI" => "CIV",
        "CK" => "COK",
        "CL" => "CHL",
        "CM" => "CMR",
        "CN" => "CHN",
        "CO" => "COL",
        "CR" => "CRI",
        "CU" => "CUB",
        "CV" => "CPV",
        "CW" => "CUW",
        "CX" => "CXR",
        "CY" => "CYP",
        "CZ" => "CZE",
        "DE" => "DEU",
        "DJ" => "DJI",
        "DK" => "DNK",
        "DM" => "DMA",
        "DO" => "DOM",
        "DZ" => "DZA",
        "EC" => "ECU",
        "EE" => "EST",
        "EG" => "EGY",
        "EH" => "ESH",
        "ER" => "ERI",
        "ES" => "ESP",
        "ET" => "ETH",
        "FI" => "FIN",
        "FJ" => "FJI",
        "FK" => "FLK",
        "FM" => "FSM",
        "FO" => "FRO",
        "FR" => "FRA",
        "GA" => "GAB",
        "GB" => "GBR",
        "GD" => "GRD",
        "GE" => "GEO",
        "GF" => "GUF",
        "GG" => "GGY",
        "GH" => "GHA",
        "GI" => "GIB",
        "GL" => "GRL",
        "GM" => "GMB",
        "GN" => "GIN",
        "GP" => "GLP",
        "GQ" => "GNQ",
        "GR" => "GRC",
        "GS" => "SGS",
        "GT" => "GTM",
        "GU" => "GUM",
        "GW" => "GNB",
        "GY" => "GUY",
        "HK" => "HKG",
        "HM" => "HMD",
        "HN" => "HND",
        "HR" => "HRV",
        "HT" => "HTI",
        "HU" => "HUN",
        "ID" => "IDN",
        "IE" => "IRL",
        "IL" => "ISR",
        "IM" => "IMN",
        "IN" => "IND",
        "IO" => "IOT",
        "IQ" => "IRQ",
        "IR" => "IRN",
        "IS" => "ISL",
        "IT" => "ITA",
        "JE" => "JEY",
        "JM" => "JAM",
        "JO" => "JOR",
        "JP" => "JPN",
        "KE" => "KEN",
        "KG" => "KGZ",
        "KH" => "KHM",
        "KI" => "KIR",
        "KM" => "COM",
        "KN" => "KNA",
        "KP" => "PRK",
        "KR" => "KOR",
        "KW" => "KWT",
        "KY" => "CYM",
        "KZ" => "KAZ",
        "LA" => "LAO",
        "LB" => "LBN",
        "LC" => "LCA",
        "LI" => "LIE",
        "LK" => "LKA",
        "LR" => "LBR",
        "LS" => "LSO",
        "LT" => "LTU",
        "LU" => "LUX",
        "LV" => "LVA",
        "LY" => "LBY",
        "MA" => "MAR",
        "MC" => "MCO",
        "MD" => "MDA",
        "ME" => "MNE",
        "MF" => "MAF",
        "MG" => "MDG",
        "MH" => "MHL",
        "MK" => "MKD",
        "ML" => "MLI",
        "MM" => "MMR",
        "MN" => "MNG",
        "MO" => "MAC",
        "MP" => "MNP",
        "MQ" => "MTQ",
        "MR" => "MRT",
        "MS" => "MSR",
        "MT" => "MLT",
        "MU" => "MUS",
        "MV" => "MDV",
        "MW" => "MWI",
        "MX" => "MEX",
        "MY" => "MYS",
        "MZ" => "MOZ",
        "NA" => "NAM",
        "NC" => "NCL",
        "NE" => "NER",
        "NF" => "NFK",
        "NG" => "NGA",
        "NI" => "NIC",
        "NL" => "NLD",
        "NO" => "NOR",
        "NP" => "NPL",
        "NR" => "NRU",
        "NU" => "NIU",
        "NZ" => "NZL",
        "OM" => "OMN",
        "PA" => "PAN",
        "PE" => "PER",
        "PF" => "PYF",
        "PG" => "PNG",
        "PH" => "PHL",
        "PK" => "PAK",
        "PL" => "POL",
        "PM" => "SPM",
        "PN" => "PCN",
        "PR" => "PRI",
        "PS" => "PSE",
        "PT" => "PRT",
        "PW" => "PLW",
        "PY" => "PRY",
        "QA" => "QAT",
        "RE" => "REU",
        "RO" => "ROU",
        "RS" => "SRB",
        "RU" => "RUS",
        "RW" => "RWA",
        "SA" => "SAU",
        "SB" => "SLB",
        "SC" => "SYC",
        "SD" => "SDN",
        "SE" => "SWE",
        "SG" => "SGP",
        "SH" => "SHN",
        "SI" => "SVN",
        "SJ" => "SJM",
        "SK" => "SVK",
        "SL" => "SLE",
        "SM" => "SMR",
        "SN" => "SEN",
        "SO" => "SOM",
        "SR" => "SUR",
        "SS" => "SSD",
        "ST" => "STP",
        "SV" => "SLV",
        "SX" => "SXM",
        "SY" => "SYR",
        "SZ" => "SWZ",
        "TC" => "TCA",
        "TD" => "TCD",
        "TF" => "ATF",
        "TG" => "TGO",
        "TH" => "THA",
        "TJ" => "TJK",
        "TK" => "TKL",
        "TL" => "TLS",
        "TM" => "TKM",
        "TN" => "TUN",
        "TO" => "TON",
        "TR" => "TUR",
        "TT" => "TTO",
        "TV" => "TUV",
        "TW" => "TWN",
        "TZ" => "TZA",
        "UA" => "UKR",
        "UG" => "UGA",
        "UM" => "UMI",
        "US" => "USA",
        "UY" => "URY",
        "UZ" => "UZB",
        "VA" => "VAT",
        "VC" => "VCT",
        "VE" => "VEN",
        "VG" => "VGB",
        "VI" => "VIR",
        "VN" => "VNM",
        "VU" => "VUT",
        "WF" => "WLF",
        "WS" => "WSM",
        "YE" => "YEM",
        "YT" => "MYT",
        "ZA" => "ZAF",
        "ZM" => "ZMB",
        "ZW" => "ZWE",
        _ => "",
    }
    .to_string()
}

#[derive(Deserialize)]
struct CityRow {
    #[serde(default)]
    city: Option<CityBody>,
}

#[derive(Deserialize)]
struct CityBody {
    #[serde(default)]
    names: Option<CityNames>,
}

#[derive(Deserialize)]
struct CityNames {
    #[serde(default)]
    en: Option<String>,
}

#[derive(Deserialize)]
struct OrgRow {
    #[serde(default)]
    autonomous_system_organization: Option<String>,
    #[serde(default)]
    isp: Option<String>,
    #[serde(default)]
    organization: Option<String>,
    #[serde(default)]
    domain: Option<String>,
}

pub(super) fn forwarded_tokens(headers: &HeaderMap) -> Option<Vec<String>> {
    let mut out = Vec::new();
    let mut seen = false;
    for value in headers.get_all("x-forwarded-for") {
        seen = true;
        let text = value.to_str().ok()?;
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            let part = part
                .strip_prefix('[')
                .and_then(|rest| rest.strip_suffix(']'))
                .unwrap_or(part);
            out.push(part.to_string());
        }
    }
    if !seen {
        return None;
    }
    Some(out)
}

fn lookup_field<T, F>(reader: &maxminddb::Reader<Vec<u8>>, addr: &str, pick: F) -> String
where
    T: for<'de> Deserialize<'de>,
    F: FnOnce(T) -> Option<String>,
{
    let Ok(ip) = addr.parse::<IpAddr>() else {
        return String::new();
    };
    let Ok(result) = reader.lookup(ip) else {
        return String::new();
    };
    match result.decode::<T>() {
        Ok(Some(row)) => pick(row).unwrap_or_default(),
        _ => String::new(),
    }
}

#[derive(Default, Clone)]
pub struct Parts {
    pub uri: String,
    pub args: String,
    pub request_uri: String,
    pub host: String,
    pub remote_addr: String,
    pub scheme: String,
    pub method: String,
    pub server_name: String,
    pub content_length: String,
    /// Строка протокола для `$request`: `HTTP/1.1`, `HTTP/2.0`, `HTTP/3.0`.
    pub protocol: String,
    pub remote_port: String,
    pub server_addr: String,
    pub server_port: String,
    pub https: bool,
    /// Шестнадцатеричная запись идентификатора запроса (`$request_id`).
    pub request_id: String,
    /// Оценка размера запроса: строка запроса + заголовки + Content-Length.
    pub request_length: u64,
}

/// Конфигурация FastCGI, из которой считаются `$fastcgi_script_name` и
/// `$fastcgi_path_info`. В nginx split идёт по `r->uri`, затем к имени
/// скрипта, оканчивающемуся на `/`, дописывается `fastcgi_index`.
#[derive(Clone, Debug)]
pub struct FastcgiPolicy {
    pub index: Option<String>,
    pub split: Option<regex::Regex>,
}

impl FastcgiPolicy {
    pub fn values(&self, uri: &str) -> (String, String) {
        let uri = if uri.is_empty() { "/" } else { uri };
        let (mut script, mut path) = (uri.to_string(), String::new());
        if let Some(pattern) = &self.split {
            if let Some(captures) = pattern.captures(uri) {
                script = captures
                    .get(1)
                    .map(|part| part.as_str().to_string())
                    .unwrap_or_default();
                path = captures
                    .get(2)
                    .map(|part| part.as_str().to_string())
                    .unwrap_or_default();
            }
        }
        if script.ends_with('/') {
            if let Some(index) = &self.index {
                script.push_str(index);
            }
        }
        (script, path)
    }
}

#[derive(Clone, Default)]
struct SecureValues {
    link: String,
    expires: String,
}

pub struct Req<'a> {
    pub uri: String,
    pub args: String,
    pub request_uri: String,
    pub host: String,
    pub remote_addr: String,
    pub scheme: String,
    pub method: String,
    pub server_name: String,
    pub content_length: String,
    pub protocol: String,
    pub remote_port: String,
    pub server_addr: String,
    pub server_port: String,
    pub https: bool,
    pub request_id: String,
    pub request_length: u64,
    pub(super) headers: HeaderMap,
    pub(super) assigned: HashMap<String, String>,
    /// Только переменные, объявленные `auth_request_set` и уже получившие
    /// значение. Снимок этих пар переживает конец запроса для access_log.
    pub(super) auth_captured: HashMap<String, String>,
    computed: HashMap<String, String>,
    stack: Vec<String>,
    pub(super) captures: [String; 9],
    pub extra: Vec<HeaderAdd>,
    pub(super) http: &'a HttpVars,
    secure: Option<SecureLink>,
    secure_cache: Option<SecureValues>,
    secure_evaluating: bool,
    fastcgi: Option<FastcgiPolicy>,
    pub redirect_location: String,
    pub body_text: String,
    /// Запрос уже был перенаправлен внутри сервера (`rewrite` с подменой URI:
    /// `last` или `break`, в том числе на уровне server/if). Это единственный
    /// источник маркера: он не читается из заголовков, query или пути и потому
    /// не может быть подделан клиентом. Только такой запрос (а также внутренние
    /// подзапросы auth_request/mirror, которые не создают `Req`) вправе попасть
    /// в location с `internal;`.
    pub internal_request: bool,
    /// Корень (root/alias) текущего location для `$document_root` и
    /// `$request_filename`. Меняется при внутреннем переходе.
    document_root: Option<(FileBase, LocationKind)>,
    access: Option<AccessValues>,
    /// `$upstream_http_*` отвечает auth-подзапроса; только у подзапроса.
    upstream_headers: Option<HeaderMap>,
    /// `$upstream_status` отвечает auth-подзапроса; только у подзапроса.
    upstream_status: Option<u16>,
    /// Действующие правила referer-модуля текущего контекста.
    referers: Option<Referers>,
    /// Действующая конфигурация browser-модуля текущего контекста.
    browser: Browser,
    /// Имя куки `userid` для `$uid_got`.
    userid_name: String,
    /// Ленивое состояние nginx OTel текущего запроса (не TRACE-001).
    otel: crate::otel::context::RequestState,
}

/// Снимок запроса, который переживает клиентский future. `Req` заимствует
/// `HttpVars`, поэтому фоновая задача кэша держит их клон и собирает `Req`
/// заново, не теряя `set`, root, map/geo и политики FastCGI/secure_link.
pub(crate) struct DetachedReq {
    uri: String,
    args: String,
    request_uri: String,
    host: String,
    remote_addr: String,
    scheme: String,
    method: String,
    server_name: String,
    content_length: String,
    protocol: String,
    remote_port: String,
    server_addr: String,
    server_port: String,
    https: bool,
    request_id: String,
    request_length: u64,
    headers: HeaderMap,
    assigned: HashMap<String, String>,
    auth_captured: HashMap<String, String>,
    computed: HashMap<String, String>,
    captures: [String; 9],
    extra: Vec<HeaderAdd>,
    http: HttpVars,
    secure: Option<SecureLink>,
    secure_cache: Option<SecureValues>,
    secure_evaluating: bool,
    fastcgi: Option<FastcgiPolicy>,
    redirect_location: String,
    body_text: String,
    internal_request: bool,
    document_root: Option<(FileBase, LocationKind)>,
    access: Option<AccessValues>,
    upstream_headers: Option<HeaderMap>,
    upstream_status: Option<u16>,
    referers: Option<Referers>,
    browser: Browser,
    userid_name: String,
    otel: crate::otel::context::RequestState,
    /// `$proxy_protocol_*` читаются из task-local соединения, не из полей `Req`.
    proxy: Option<crate::server::proxy_protocol::ProxyInfo>,
}

impl DetachedReq {
    /// Безусловный внутренний GET: метод и длина тела как у фонового
    /// обновления, заголовки уже без клиентских валидаторов и Range.
    pub(crate) fn prepare_unconditional_get(&mut self, headers: HeaderMap) {
        self.method = "GET".to_string();
        self.content_length = "0".to_string();
        self.headers = headers;
    }

    pub(crate) fn proxy(&self) -> Option<crate::server::proxy_protocol::ProxyInfo> {
        self.proxy
    }

    pub(crate) fn as_req(&self) -> Req<'_> {
        Req {
            uri: self.uri.clone(),
            args: self.args.clone(),
            request_uri: self.request_uri.clone(),
            host: self.host.clone(),
            remote_addr: self.remote_addr.clone(),
            scheme: self.scheme.clone(),
            method: self.method.clone(),
            server_name: self.server_name.clone(),
            content_length: self.content_length.clone(),
            protocol: self.protocol.clone(),
            remote_port: self.remote_port.clone(),
            server_addr: self.server_addr.clone(),
            server_port: self.server_port.clone(),
            https: self.https,
            request_id: self.request_id.clone(),
            request_length: self.request_length,
            headers: self.headers.clone(),
            assigned: self.assigned.clone(),
            auth_captured: self.auth_captured.clone(),
            computed: self.computed.clone(),
            stack: Vec::new(),
            captures: self.captures.clone(),
            extra: self.extra.clone(),
            http: &self.http,
            secure: self.secure.clone(),
            secure_cache: self.secure_cache.clone(),
            secure_evaluating: self.secure_evaluating,
            fastcgi: self.fastcgi.clone(),
            redirect_location: self.redirect_location.clone(),
            body_text: self.body_text.clone(),
            internal_request: self.internal_request,
            document_root: self.document_root.clone(),
            access: self.access.clone(),
            upstream_headers: self.upstream_headers.clone(),
            upstream_status: self.upstream_status,
            referers: self.referers.clone(),
            browser: self.browser.clone(),
            userid_name: self.userid_name.clone(),
            otel: self.otel.clone(),
        }
    }
}

impl<'a> Req<'a> {
    pub fn from_parts(parts: Parts, headers: HeaderMap, http: &'a HttpVars) -> Self {
        Self {
            uri: parts.uri,
            args: parts.args,
            request_uri: parts.request_uri,
            host: parts.host,
            remote_addr: parts.remote_addr,
            scheme: parts.scheme,
            method: parts.method,
            server_name: parts.server_name,
            content_length: parts.content_length,
            protocol: parts.protocol,
            remote_port: parts.remote_port,
            server_addr: parts.server_addr,
            server_port: parts.server_port,
            https: parts.https,
            request_id: parts.request_id,
            request_length: parts.request_length,
            headers,
            assigned: HashMap::new(),
            auth_captured: HashMap::new(),
            computed: HashMap::new(),
            stack: Vec::new(),
            captures: std::array::from_fn(|_| String::new()),
            extra: Vec::new(),
            http,
            secure: None,
            secure_cache: None,
            secure_evaluating: false,
            fastcgi: None,
            redirect_location: String::new(),
            body_text: String::new(),
            internal_request: false,
            document_root: None,
            access: None,
            upstream_headers: None,
            upstream_status: None,
            referers: None,
            browser: Browser::default(),
            userid_name: "uid".to_string(),
            otel: crate::otel::context::RequestState::default(),
        }
    }

    /// Клон карт `map`/`geo`/`split_clients`/GeoIP этого запроса. Поле
    /// `http` закрыто, а фоновый снимок не может держать исходную ссылку.
    pub(crate) fn clone_http_vars(&self) -> HttpVars {
        self.http.clone()
    }

    /// Снять состояние раскрытия переменных для задачи, которая переживёт
    /// клиентский запрос. `HttpVars` копируется: исходная ссылка умрёт вместе
    /// с запросом.
    pub(crate) fn detach(&self) -> DetachedReq {
        DetachedReq {
            uri: self.uri.clone(),
            args: self.args.clone(),
            request_uri: self.request_uri.clone(),
            host: self.host.clone(),
            remote_addr: self.remote_addr.clone(),
            scheme: self.scheme.clone(),
            method: self.method.clone(),
            server_name: self.server_name.clone(),
            content_length: self.content_length.clone(),
            protocol: self.protocol.clone(),
            remote_port: self.remote_port.clone(),
            server_addr: self.server_addr.clone(),
            server_port: self.server_port.clone(),
            https: self.https,
            request_id: self.request_id.clone(),
            request_length: self.request_length,
            headers: self.headers.clone(),
            assigned: self.assigned.clone(),
            auth_captured: self.auth_captured.clone(),
            computed: self.computed.clone(),
            captures: self.captures.clone(),
            extra: self.extra.clone(),
            http: self.clone_http_vars(),
            secure: self.secure.clone(),
            secure_cache: self.secure_cache.clone(),
            secure_evaluating: self.secure_evaluating,
            fastcgi: self.fastcgi.clone(),
            redirect_location: self.redirect_location.clone(),
            body_text: self.body_text.clone(),
            internal_request: self.internal_request,
            document_root: self.document_root.clone(),
            access: self.access.clone(),
            upstream_headers: self.upstream_headers.clone(),
            upstream_status: self.upstream_status,
            referers: self.referers.clone(),
            browser: self.browser.clone(),
            userid_name: self.userid_name.clone(),
            otel: self.otel.clone(),
            proxy: crate::server::proxy_protocol::current(),
        }
    }

    /// Применить конфигурацию location/server для переменных referer- и
    /// browser-модулей (они читают loc_conf запроса, как в nginx).
    pub fn set_extra(&mut self, extra: &Extra) {
        if self.referers != extra.referers || self.browser != extra.browser {
            self.referers = extra.referers.clone();
            self.browser = extra.browser.clone();
            self.computed.clear();
        }
        if self.userid_name != extra.userid.name {
            self.userid_name = extra.userid.name.clone();
            self.computed.clear();
        }
        self.otel.set_level(&extra.trace);
    }

    /// Зафиксировать effective `otel_trace` на первом подходящем rewrite-проходе.
    /// Явный `otel_trace off` тоже фиксирует решение; отсутствие директивы —
    /// нет, чтобы location ниже мог задать свой `otel_trace`.
    pub fn otel_begin_rewrite(&mut self) {
        if !self.otel.decided() {
            if let Some(template) = self.otel.level().trace.clone() {
                let value = self.expand(&template);
                let sampled = crate::otel::sampling::sampled(value.as_deref().map_err(|_| ()));
                self.otel.decide(sampled);
            }
        }
        // sampled=true сам по себе не заставляет генерировать ID здесь:
        // контекст понадобится только для инъекции или финального span'а.
        // Так location может уточнить `otel_trace_context` до первого
        // фактического создания контекста.
        if self.otel.level().context != crate::otel::TraceContextMode::Ignore {
            self.otel_ensure_context();
        }
    }

    /// Восстановить сохранённое состояние (лог-фаза/финальный snapshot).
    pub fn otel_restore(&mut self, state: crate::otel::context::RequestState) {
        self.otel = state;
    }

    pub fn otel_state(&self) -> &crate::otel::context::RequestState {
        &self.otel
    }

    /// Создать контекст, если его ещё нет; вне OTel-сценариев не вызывается.
    pub fn otel_ensure_context(&mut self) {
        if self.otel.has_context() {
            return;
        }
        let mode = self.otel.level().context;
        let context = crate::otel::context::create_context(&self.headers, mode);
        self.otel.set_context(context);
    }

    /// Заголовки для исходящего proxy/gRPC только в режимах inject/propagate.
    pub fn otel_injection(&mut self) -> Option<crate::otel::context::Injection> {
        let mode = self.otel.level().context;
        if !matches!(
            mode,
            crate::otel::TraceContextMode::Inject | crate::otel::TraceContextMode::Propagate
        ) {
            return None;
        }
        self.otel_ensure_context();
        let context = self.otel.context()?.clone();
        let sampled = self.otel.sampled();
        let tracestate = if mode == crate::otel::TraceContextMode::Propagate {
            context.tracestate.clone()
        } else {
            None
        };
        Some(crate::otel::context::Injection {
            traceparent: context.traceparent(sampled),
            tracestate,
        })
    }

    fn otel_builtin(&mut self, name: &str) -> Option<String> {
        if !matches!(
            name,
            "otel_trace_id" | "otel_span_id" | "otel_parent_id" | "otel_parent_sampled"
        ) {
            return None;
        }
        self.otel_ensure_context();
        let context = self.otel.context()?;
        Some(match name {
            "otel_trace_id" => context.trace_id_hex(),
            "otel_span_id" => context.span_id_hex(),
            "otel_parent_id" => context.parent_id_hex(),
            _ => context.parent_sampled_value().to_string(),
        })
    }

    /// Подставить итоговые величины ответа/тела (лог-фаза).
    pub fn set_access(&mut self, access: AccessValues) {
        self.access = Some(access);
    }

    pub fn set_remote(&mut self, addr: String) {
        if self.remote_addr != addr {
            self.remote_addr = addr;
            self.computed.clear();
        }
    }

    /// Сменить `$remote_port` (realip с `proxy_protocol` меняет и порт).
    /// Зависимые map/geo, как и в `set_remote`, пересчитываются.
    pub fn set_remote_port(&mut self, port: String) {
        if self.remote_port != port {
            self.remote_port = port;
            self.computed.clear();
        }
    }

    pub fn bind(&mut self, name: &str, value: String) {
        self.assigned.insert(name.to_string(), value);
    }

    /// Copy assigned variables from the parent request onto a subrequest.
    /// Auth `proxy_bind` uses this so a parent-location `set` is visible.
    pub(crate) fn inherit_assigned(&mut self, parent: &Req<'_>) {
        self.assigned = parent.assigned.clone();
    }

    /// Явное сохранение `auth_request_set`: в отличие от обычного `bind`,
    /// фиксирует имя для снимка access_log. Повторное присваивание в том же
    /// запросе перекрывает прежнее значение, как запись в r->variables.
    pub(crate) fn bind_auth(&mut self, name: &str, value: String) {
        self.assigned.insert(name.to_string(), value.clone());
        self.auth_captured.insert(name.to_string(), value);
    }

    pub(crate) fn auth_values(&self) -> HashMap<String, String> {
        self.auth_captured.clone()
    }

    /// Вычислить `auth_request_set` по завершённому auth-подзапросу.
    ///
    /// В nginx complex value раскрывается с `ctx->subrequest`, при этом массив
    /// переменных общий с основным запросом. Поэтому подзапрос получает копию
    /// уже присвоенных переменных и собственные request/response-поля, а
    /// результаты по порядку записываются и в него, и в основной запрос.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn apply_auth_sets(
        &mut self,
        sets: &[crate::access::AuthSet],
        uri: &str,
        headers: HeaderMap,
        sent_headers: &HeaderMap,
        status: u16,
        upstream: bool,
    ) -> Result<(), ()> {
        if sets.is_empty() {
            return Ok(());
        }
        let http = self.http;
        let mut sub = Req {
            uri: uri.to_string(),
            args: String::new(),
            request_uri: self.request_uri.clone(),
            host: self.host.clone(),
            remote_addr: self.remote_addr.clone(),
            scheme: self.scheme.clone(),
            method: self.method.clone(),
            server_name: self.server_name.clone(),
            content_length: String::new(),
            protocol: self.protocol.clone(),
            remote_port: self.remote_port.clone(),
            server_addr: self.server_addr.clone(),
            server_port: self.server_port.clone(),
            https: self.https,
            request_id: self.request_id.clone(),
            request_length: 0,
            headers,
            assigned: self.assigned.clone(),
            auth_captured: HashMap::new(),
            computed: self.computed.clone(),
            stack: Vec::new(),
            captures: std::array::from_fn(|_| String::new()),
            extra: Vec::new(),
            http,
            secure: None,
            secure_cache: None,
            secure_evaluating: false,
            fastcgi: None,
            redirect_location: String::new(),
            body_text: String::new(),
            internal_request: true,
            document_root: None,
            access: Some(AccessValues {
                status,
                sent_headers: sent_headers.clone(),
                ..AccessValues::default()
            }),
            upstream_headers: upstream.then(|| sent_headers.clone()),
            upstream_status: upstream.then_some(status),
            referers: self.referers.clone(),
            browser: self.browser.clone(),
            userid_name: self.userid_name.clone(),
            otel: self.otel.clone(),
        };
        for set in sets {
            let value = sub.expand(&set.value)?;
            sub.bind(&set.name, value.clone());
            self.bind_auth(&set.name, value);
        }
        Ok(())
    }

    /// Задать действующую пару `secure_link`/`secure_link_md5` локации.
    /// Смена политики (в том числе после rewrite) сбрасывает вычисленное.
    pub fn set_secure(&mut self, policy: Option<SecureLink>) {
        self.secure = policy;
        self.secure_cache = None;
    }

    /// Задать `fastcgi_index`/`fastcgi_split_path_info` текущей локации.
    pub fn set_fastcgi(&mut self, policy: Option<FastcgiPolicy>) {
        self.fastcgi = policy;
    }

    /// Задать действующий root/alias location. Вызывается перед rewrite-фазой
    /// каждого location (и server rewrite), чтобы `$document_root` и
    /// `$request_filename` следовали за внутренними переходами.
    pub fn set_document_root(&mut self, root: Option<(FileBase, LocationKind)>) {
        self.document_root = root;
    }

    pub fn get(&mut self, name: &str) -> String {
        if let Some(value) = self.assigned.get(name) {
            return value.clone();
        }
        if let Some(value) = self.otel_builtin(name) {
            return value;
        }
        if name == "secure_link" {
            self.ensure_secure();
            return self
                .secure_cache
                .as_ref()
                .map(|values| values.link.clone())
                .unwrap_or_default();
        }
        if name == "secure_link_expires" {
            self.ensure_secure();
            return self
                .secure_cache
                .as_ref()
                .map(|values| values.expires.clone())
                .unwrap_or_default();
        }
        if name == "fastcgi_script_name" || name == "fastcgi_path_info" {
            let Some(policy) = &self.fastcgi else {
                return String::new();
            };
            let (script, path) = policy.values(&self.uri);
            return if name == "fastcgi_script_name" {
                script
            } else {
                path
            };
        }
        if let Some(value) = self.computed.get(name) {
            return value.clone();
        }
        if self.stack.iter().any(|item| item == name) || self.stack.len() >= MAX_DEPTH {
            return String::new();
        }
        if let Some(index) = self.http.maps.iter().position(|item| item.dest == name) {
            let volatile = self.http.maps[index].volatile;
            self.stack.push(name.to_string());
            let value = self.eval_map(index);
            self.stack.pop();
            if !volatile {
                self.computed.insert(name.to_string(), value.clone());
            }
            return value;
        }
        if let Some(index) = self.http.geos.iter().position(|item| item.dest == name) {
            let volatile = self.http.geos[index].volatile;
            self.stack.push(name.to_string());
            let value = self.eval_geo(index);
            self.stack.pop();
            if !volatile {
                self.computed.insert(name.to_string(), value.clone());
            }
            return value;
        }
        if let Some(index) = self.http.splits.iter().position(|item| item.dest == name) {
            self.stack.push(name.to_string());
            let value = self.eval_split(index);
            self.stack.pop();
            self.computed.insert(name.to_string(), value.clone());
            return value;
        }
        self.builtin(name)
    }

    fn ensure_secure(&mut self) {
        if self.secure_cache.is_some() || self.secure_evaluating {
            return;
        }
        let Some(policy) = self.secure.clone() else {
            return;
        };
        self.secure_evaluating = true;
        let values = self.evaluate_secure(&policy);
        self.secure_evaluating = false;
        self.secure_cache = Some(values);
    }

    fn evaluate_secure(&mut self, policy: &SecureLink) -> SecureValues {
        let Ok(text) = self.expand(&policy.expires) else {
            return SecureValues::default();
        };
        let (hash_text, expires, expiry) = match text.split_once(',') {
            Some((hash, expires)) => {
                let Some(expiry) = parse_expiry(expires) else {
                    return SecureValues::default();
                };
                (hash, expires, Some(expiry))
            }
            None => (text.as_str(), "", None),
        };
        // nginx выставляет контекст срока до проверки хеша: выражение
        // secure_link_md5 (и add_header) видят исходную строку срока.
        self.secure_cache = Some(SecureValues {
            link: String::new(),
            expires: expires.to_string(),
        });
        let empty = || SecureValues {
            link: String::new(),
            expires: expires.to_string(),
        };
        if hash_text.len() > 24 {
            return empty();
        }
        let Some(hash) =
            crate::extra::base64url_decode(hash_text).filter(|bytes| bytes.len() == 16)
        else {
            return empty();
        };
        let Ok(source) = self.expand(&policy.md5) else {
            return empty();
        };
        let digest = crate::extra::md5_digest(source.as_bytes());
        if !constant_time_eq(&hash, &digest) {
            return empty();
        }
        let link = if expiry.is_some_and(|expiry| expiry < now_unix()) {
            "0"
        } else {
            "1"
        };
        SecureValues {
            link: link.to_string(),
            expires: expires.to_string(),
        }
    }

    fn geoip_field<F>(&self, pick: F) -> String
    where
        F: FnOnce(&GeoIp, &str) -> String,
    {
        let addr = self
            .http
            .geoip
            .lookup_addr(&self.remote_addr, &self.headers);
        pick(&self.http.geoip, &addr)
    }

    fn builtin(&self, name: &str) -> String {
        if let Some(header) = name.strip_prefix("upstream_http_") {
            return self
                .upstream_headers
                .as_ref()
                .map(|headers| header_value(headers, header))
                .unwrap_or_default();
        }
        if name == "upstream_status" {
            return self
                .upstream_status
                .map(|status| status.to_string())
                .unwrap_or_default();
        }
        if let Some(arg) = name.strip_prefix("arg_") {
            return arg_value(&self.args, arg);
        }
        if let Some(header) = name.strip_prefix("http_") {
            return header_value(&self.headers, header);
        }
        if let Some(cookie) = name.strip_prefix("cookie_") {
            return cookie_value(&self.headers, cookie);
        }
        if let Some(header) = name.strip_prefix("sent_http_") {
            return self
                .access
                .as_ref()
                .map(|access| header_value(&access.sent_headers, header))
                .unwrap_or_default();
        }
        match name {
            "uri" | "document_uri" => self.uri.clone(),
            "request_uri" => self.request_uri.clone(),
            // nginx: $query_string is a pure alias of $args. It is computed
            // from the current (possibly rewritten) query string.
            "args" | "query_string" => self.args.clone(),
            "host" => self.host.clone(),
            "remote_addr" | "binary_remote_addr" => self.remote_addr.clone(),
            // Данные PROXY protocol заголовка текущего TCP-соединения.
            // Присутствуют даже без set_real_ip_from (в отличие от подмены
            // $remote_addr через real_ip_header proxy_protocol).
            "proxy_protocol_addr" => crate::server::proxy_protocol::current()
                .and_then(|info| info.source)
                .map(|source| source.ip().to_string())
                .unwrap_or_default(),
            "proxy_protocol_port" => crate::server::proxy_protocol::current()
                .and_then(|info| info.source)
                .map(|source| source.port().to_string())
                .unwrap_or_default(),
            "proxy_protocol_server_addr" => crate::server::proxy_protocol::current()
                .and_then(|info| info.destination)
                .map(|destination| destination.ip().to_string())
                .unwrap_or_default(),
            "proxy_protocol_server_port" => crate::server::proxy_protocol::current()
                .and_then(|info| info.destination)
                .map(|destination| destination.port().to_string())
                .unwrap_or_default(),
            // $request_scheme is a compatibility alias for $scheme.
            "scheme" | "request_scheme" => self.scheme.clone(),
            "request_method" => self.method.clone(),
            "server_name" => self.server_name.clone(),
            // nginx uses "HTTP/1.0", "HTTP/1.1" and (for HTTP/2) "HTTP/2.0".
            // req.protocol is exactly that line, so the FastCGI parameter is
            // populated even when the stock fastcgi_params file spells out
            // SERVER_PROTOCOL explicitly.
            "server_protocol" => self.protocol.clone(),
            // Compatibility name from stock fastcgi_params
            // (`SERVER_SOFTWARE nginx/$nginx_version`). nginx exposes only its
            // own numeric version here; nginr has no nginx version, so the
            // truthful server version is its own package version ("0.1.0").
            "nginx_version" => env!("CARGO_PKG_VERSION").to_string(),
            "pid" => std::process::id().to_string(),
            "hostname" => crate::config::system_hostname(),
            "content_length" => self.content_length.clone(),
            "content_type" => header_value(&self.headers, "content-type"),
            "remote_port" => self.remote_port.clone(),
            "server_addr" => self.server_addr.clone(),
            "server_port" => self.server_port.clone(),
            "https" => {
                if self.https {
                    "on".to_string()
                } else {
                    String::new()
                }
            }
            "is_args" => {
                if self.args.is_empty() {
                    String::new()
                } else {
                    "?".to_string()
                }
            }
            "request_id" => self.request_id.clone(),
            "request" => format!("{} {} {}", self.method, self.request_uri, self.protocol),
            "request_length" => self.request_length.to_string(),
            "time_local" => log_time_local(),
            "remote_user" => remote_user(&self.headers),
            "status" => self
                .access
                .as_ref()
                .map(|access| access.status.to_string())
                .unwrap_or_default(),
            "request_time" => self
                .access
                .as_ref()
                .map(|access| format!("{:.3}", access.request_time.as_secs_f64()))
                .unwrap_or_default(),
            "body_bytes_sent" => self
                .access
                .as_ref()
                .map(|access| access.body_bytes_sent.to_string())
                .unwrap_or_default(),
            "bytes_sent" => self
                .access
                .as_ref()
                .map(|access| access.bytes_sent.to_string())
                .unwrap_or_default(),
            "geoip_country_code" => {
                let addr = self
                    .http
                    .geoip
                    .lookup_addr(&self.remote_addr, &self.headers);
                self.http.geoip.country_code(&addr)
            }
            "geoip_city" => {
                let addr = self
                    .http
                    .geoip
                    .lookup_addr(&self.remote_addr, &self.headers);
                self.http.geoip.city_name(&addr)
            }
            "geoip_org" => {
                let addr = self
                    .http
                    .geoip
                    .lookup_addr(&self.remote_addr, &self.headers);
                self.http.geoip.org_name(&addr)
            }
            "geoip_country_code3" => self.geoip_field(|geo, addr| geo.country_code3(addr)),
            "geoip_country_name" => self.geoip_field(|geo, addr| geo.country_name(addr)),
            "geoip_city_country_code" => self.geoip_field(|geo, addr| geo.city_country_code(addr)),
            "geoip_city_country_code3" => {
                self.geoip_field(|geo, addr| geo.city_country_code3(addr))
            }
            "geoip_city_country_name" => self.geoip_field(|geo, addr| geo.city_country_name(addr)),
            "geoip_city_continent_code" => {
                self.geoip_field(|geo, addr| geo.city_continent_code(addr))
            }
            "geoip_region" => self.geoip_field(|geo, addr| geo.city_region(addr)),
            "geoip_region_name" => self.geoip_field(|geo, addr| geo.city_region_name(addr)),
            "geoip_postal_code" => self.geoip_field(|geo, addr| geo.city_postal(addr)),
            "geoip_latitude" => self.geoip_field(|geo, addr| geo.city_latitude(addr)),
            "geoip_longitude" => self.geoip_field(|geo, addr| geo.city_longitude(addr)),
            "geoip_dma_code" => self.geoip_field(|geo, addr| geo.city_dma(addr)),
            "geoip_area_code" => self.geoip_field(|geo, addr| geo.city_area(addr)),
            "uid_got" => {
                let userid = crate::extra::Userid {
                    name: self.userid_name.clone(),
                    ..crate::extra::Userid::default()
                };
                crate::extra::uid_got(
                    &userid,
                    self.headers
                        .get(header::COOKIE)
                        .and_then(|value| value.to_str().ok()),
                )
            }
            "uid_set" => crate::extra::uid_set(),
            "document_root" => self
                .document_root
                .as_ref()
                .map(|(base, _)| base.path().to_string_lossy().into_owned())
                .unwrap_or_default(),
            // nginx resolves symlinks in the document root. If the root does
            // not exist (or cannot be resolved) keep the configured textual
            // value rather than turning the variable empty.
            "realpath_root" => self
                .document_root
                .as_ref()
                .map(|(base, _)| {
                    let path = base.path();
                    std::fs::canonicalize(path)
                        .map(|real| real.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| path.to_string_lossy().into_owned())
                })
                .unwrap_or_default(),
            "request_filename" => self
                .document_root
                .as_ref()
                .map(|(base, kind)| request_filename(base, kind, &self.uri))
                .unwrap_or_default(),
            "invalid_referer" => {
                let raw = self
                    .headers
                    .get(header::REFERER)
                    .map(|value| value.as_bytes());
                if crate::extra::referer_invalid(self.referers.as_ref(), raw) {
                    "1".to_string()
                } else {
                    String::new()
                }
            }
            "modern_browser" => self.browser.modern_browser(self.user_agent()).to_string(),
            "ancient_browser" => self.browser.ancient_browser(self.user_agent()).to_string(),
            "msie" => {
                if crate::extra::msie_browser(self.user_agent()) {
                    "1".to_string()
                } else {
                    String::new()
                }
            }
            _ => String::new(),
        }
    }

    fn user_agent(&self) -> Option<&[u8]> {
        self.headers
            .get(header::USER_AGENT)
            .map(|value| value.as_bytes())
    }

    pub fn expand(&mut self, template: &Template) -> Result<String, ()> {
        let mut out = String::new();
        for piece in &template.pieces {
            let part = match piece {
                Piece::Text(text) => text.clone(),
                Piece::Var(name) => self.get(name),
                Piece::Capture(index) => self
                    .captures
                    .get(usize::from(*index) - 1)
                    .cloned()
                    .unwrap_or_default(),
            };
            if out.len().saturating_add(part.len()) > MAX_EXPAND {
                return Err(());
            }
            out.push_str(&part);
        }
        Ok(out)
    }
}

fn parse_expiry(text: &str) -> Option<i64> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let value: i64 = text.parse().ok()?;
    (value > 0).then_some(value)
}

/// Сравнение 16-байтовых MD5 без раннего выхода.
fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0u8;
    for (a, b) in left.iter().zip(right) {
        difference |= a ^ b;
    }
    std::hint::black_box(difference) == 0
}

fn now_unix() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| i64::try_from(duration.as_secs()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

fn strip_prefix_remainder<'a>(prefix: &str, uri: &'a str) -> &'a str {
    if uri.len() < prefix.len() || !uri.starts_with(prefix) {
        return "";
    }
    &uri[prefix.len()..]
}

/// `$request_filename`: root + uri целиком либо alias + остаток URI после
/// префикса location. Как и файловый runtime, не выпускает `..`/`:`, чтобы
/// URI с dot-segment не превращался в stat за пределами каталога.
fn request_filename(base: &FileBase, kind: &LocationKind, uri: &str) -> String {
    if uri.is_empty()
        || uri
            .split(['/', '\\'])
            .any(|part| part == ".." || part.contains(':') || part.contains('\0'))
    {
        return String::new();
    }
    let base_text = base.path().to_string_lossy();
    match base {
        FileBase::Root(_) => {
            let root = base_text.trim_end_matches(['/', '\\']);
            format!("{root}{uri}")
        }
        FileBase::Alias(_) => {
            let remainder = match kind {
                LocationKind::Exact(_) => "",
                LocationKind::Prefix { path, .. } => strip_prefix_remainder(path, uri),
                LocationKind::Regex { .. } => return String::new(),
            };
            format!("{base_text}{remainder}")
        }
    }
}
