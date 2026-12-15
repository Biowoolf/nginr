//! Доступ: адрес, Basic, лимиты соединений и частоты, подмена адреса клиента.
//! Состояние зон живёт в процессе и не выделяет `size` байт заранее.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::header::{self, HeaderMap, HeaderValue};

mod bcrypt;
mod blowfish;
mod password;

use password::{StoredHash, MAX_PASSWORD_LEN};

const MAX_ZONE_KEYS: usize = 100_000;
const MAX_USER_FILE: u64 = 1024 * 1024;
const MAX_BASIC_TOKEN: usize = 16 * 1024;
const MAX_USER_LINE: usize = 4096;
const MAX_DELAY: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Satisfy {
    All,
    Any,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyKind {
    Binary,
    Text,
}

impl KeyKind {
    /// Безопасное статическое имя вида ключа для атрибутов трассировки.
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Binary => "binary",
            Self::Text => "text",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealHeader {
    XRealIp,
    XForwardedFor,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    All,
    Net(Net),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Net {
    V4 { addr: Ipv4Addr, prefix: u8 },
    V6 { addr: Ipv6Addr, prefix: u8 },
}

impl Net {
    pub fn contains(self, ip: IpAddr) -> bool {
        match (self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(ip)) => v4_match(ip, addr, prefix),
            (Self::V6 { addr, prefix }, IpAddr::V6(ip)) => v6_match(ip, addr, prefix),
            _ => false,
        }
    }
}

fn v4_match(ip: Ipv4Addr, addr: Ipv4Addr, prefix: u8) -> bool {
    if prefix > 32 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = u32::MAX << (32 - prefix);
    (u32::from(ip) & mask) == (u32::from(addr) & mask)
}

fn v6_match(ip: Ipv6Addr, addr: Ipv6Addr, prefix: u8) -> bool {
    if prefix > 128 {
        return false;
    }
    if prefix == 0 {
        return true;
    }
    let mask = u128::MAX << (128 - prefix);
    (u128::from(ip) & mask) == (u128::from(addr) & mask)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rule {
    pub allow: bool,
    pub target: Target,
}

#[derive(Clone)]
pub struct BasicUser {
    pub name: String,
    pub(crate) credential: StoredHash,
}

impl BasicUser {
    /// Пользователь с хешем `{SHA}` — base64 SHA1 от пароля.
    pub fn sha1(name: impl Into<String>, password: &str) -> Self {
        Self {
            name: name.into(),
            credential: StoredHash::Sha1(sha1(password.as_bytes())),
        }
    }
}

impl std::fmt::Debug for BasicUser {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BasicUser")
            .field("name", &self.name)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct BasicAuth {
    pub realm: String,
    pub users: Arc<Vec<BasicUser>>,
}

#[derive(Debug, Clone)]
pub struct RealIp {
    pub from: Vec<Net>,
    pub header: RealHeader,
    pub recursive: bool,
}

impl Default for RealIp {
    fn default() -> Self {
        Self {
            from: Vec::new(),
            header: RealHeader::XRealIp,
            recursive: false,
        }
    }
}

/// Набор методов `limit_except` из фиксированной таблицы nginx. Бит означает,
/// что метод перечислен в блоке и обходит его ограничения. Имена методов в
/// конфигурации сравниваются без учёта регистра (как `ngx_strcasecmp`), а
/// метод запроса — строго по точному имени: `get` для nginx неизвестный метод,
/// а не GET, и потому попадает под ограничения блока.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct MethodMask(u16);

impl MethodMask {
    const GET: u16 = 1 << 0;
    const HEAD: u16 = 1 << 1;
    const POST: u16 = 1 << 2;
    const PUT: u16 = 1 << 3;
    const DELETE: u16 = 1 << 4;
    const MKCOL: u16 = 1 << 5;
    const COPY: u16 = 1 << 6;
    const MOVE: u16 = 1 << 7;
    const OPTIONS: u16 = 1 << 8;
    const PROPFIND: u16 = 1 << 9;
    const PROPPATCH: u16 = 1 << 10;
    const LOCK: u16 = 1 << 11;
    const UNLOCK: u16 = 1 << 12;
    const PATCH: u16 = 1 << 13;

    fn bit(token: &str) -> Option<u16> {
        Some(match token {
            "GET" => Self::GET,
            "HEAD" => Self::HEAD,
            "POST" => Self::POST,
            "PUT" => Self::PUT,
            "DELETE" => Self::DELETE,
            "MKCOL" => Self::MKCOL,
            "COPY" => Self::COPY,
            "MOVE" => Self::MOVE,
            "OPTIONS" => Self::OPTIONS,
            "PROPFIND" => Self::PROPFIND,
            "PROPPATCH" => Self::PROPPATCH,
            "LOCK" => Self::LOCK,
            "UNLOCK" => Self::UNLOCK,
            "PATCH" => Self::PATCH,
            _ => return None,
        })
    }

    /// Добавляет метод из аргументов `limit_except`. Возвращает false для
    /// имени вне таблицы nginx (в том числе для `all`).
    pub fn insert_config(&mut self, name: &str) -> bool {
        let upper = name.to_ascii_uppercase();
        let Some(bit) = Self::bit(&upper) else {
            return false;
        };
        self.0 |= bit;
        true
    }

    /// Постобработка списка методов как в `ngx_http_core_limit_except`:
    /// указанный GET освобождает также HEAD, а HEAD без GET не освобождает
    /// ничего (HEAD остаётся под ограничениями блока).
    pub fn finish_config(&mut self) {
        if self.0 & Self::GET != 0 {
            self.0 |= Self::HEAD;
        } else {
            self.0 &= !Self::HEAD;
        }
    }

    /// Перечислен ли метод запроса в блоке (освобождён ли он от ограничений).
    pub fn contains(self, method: &str) -> bool {
        Self::bit(method).is_some_and(|bit| self.0 & bit != 0)
    }

    #[cfg(test)]
    pub fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Действующая политика `limit_except` для методов, не перечисленных в
/// блоке. `rules`/`basic` уже слиты с политикой объемлющего location по
/// правилам nginx: собственные allow/deny заменяют внешние правила целиком,
/// а `auth_basic` и `auth_basic_user_file` переопределяются независимо и
/// иначе наследуются.
#[derive(Debug, Clone)]
pub struct LimitExcept {
    pub methods: MethodMask,
    pub rules: Vec<Rule>,
    pub basic: Option<BasicAuth>,
}

#[derive(Debug, Clone)]
pub struct ConnLimit {
    pub zone: Arc<ConnZone>,
    pub limit: u64,
}

#[derive(Debug, Clone)]
pub struct ReqLimit {
    pub zone: Arc<ReqZone>,
    pub burst: u32,
    pub nodelay: bool,
}

/// Одно присваивание `auth_request_set`: значение вычисляется по ответу
/// auth-подзапроса и сохраняется в переменной основного запроса.
#[derive(Clone)]
pub struct AuthSet {
    pub name: String,
    pub value: crate::vars::Template,
}

impl std::fmt::Debug for AuthSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthSet")
            .field("name", &self.name)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub struct Access {
    pub rules: Vec<Rule>,
    pub satisfy: Satisfy,
    pub basic: Option<BasicAuth>,
    pub auth_request: Option<String>,
    /// `auth_request_set` этого контекста. Собственный список замещает
    /// унаследованный целиком; порядок директив сохраняется.
    pub auth_request_sets: Vec<AuthSet>,
    pub real_ip: RealIp,
    pub conn: Vec<ConnLimit>,
    pub req: Vec<ReqLimit>,
    pub conn_status: u16,
    pub conn_dry_run: bool,
    pub req_status: u16,
    /// `limit_except` этого location; location-only, не наследуется.
    pub limit_except: Option<LimitExcept>,
    /// `internal;` этого location; location-only, не наследуется и не может
    /// быть задан заголовком запроса.
    pub internal: bool,
}

impl std::fmt::Debug for Access {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Access")
            .field("rules", &self.rules.len())
            .field("satisfy", &self.satisfy)
            .field("basic", &self.basic.is_some())
            .field("auth_request", &self.auth_request)
            .field("auth_request_sets", &self.auth_request_sets.len())
            .field("conn", &self.conn.len())
            .field("req", &self.req.len())
            .field("limit_except", &self.limit_except.is_some())
            .field("internal", &self.internal)
            .finish()
    }
}

impl Default for Access {
    fn default() -> Self {
        Self {
            rules: Vec::new(),
            satisfy: Satisfy::All,
            basic: None,
            auth_request: None,
            auth_request_sets: Vec::new(),
            real_ip: RealIp::default(),
            conn: Vec::new(),
            req: Vec::new(),
            conn_status: 503,
            conn_dry_run: false,
            req_status: 503,
            limit_except: None,
            internal: false,
        }
    }
}

impl Access {
    /// nginx применяет `limit_except` не к перечисленным, а ко всем остальным
    /// методам: для них действует вложенная политика (свои allow/deny и
    /// Basic, при отсутствии — унаследованные от location), остальные
    /// проверки (`satisfy`, `auth_request`, лимиты) остаются внешними.
    pub fn for_method<'a>(&'a self, method: &str) -> Cow<'a, Access> {
        match &self.limit_except {
            Some(limit) if !limit.methods.contains(method) => Cow::Owned(Access {
                rules: limit.rules.clone(),
                basic: limit.basic.clone(),
                limit_except: None,
                ..self.clone()
            }),
            _ => Cow::Borrowed(self),
        }
    }
}

#[derive(Debug, Default)]
pub struct Zones {
    conn: HashMap<String, Arc<ConnZone>>,
    req: HashMap<String, Arc<ReqZone>>,
}

impl Zones {
    pub fn insert_conn(&mut self, name: String, kind: KeyKind, declared: u64) {
        self.conn
            .insert(name, Arc::new(ConnZone::new(kind, declared)));
    }

    pub fn insert_req(&mut self, name: String, kind: KeyKind, declared: u64, rate: i64) {
        self.req
            .insert(name, Arc::new(ReqZone::new(kind, declared, rate)));
    }

    pub fn conn(&self, name: &str) -> Option<Arc<ConnZone>> {
        self.conn.get(name).cloned()
    }

    pub fn req(&self, name: &str) -> Option<Arc<ReqZone>> {
        self.req.get(name).cloned()
    }
}

pub struct ConnZone {
    kind: KeyKind,
    declared: u64,
    slots: Mutex<HashMap<String, u64>>,
}

impl std::fmt::Debug for ConnZone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnZone")
            .field("kind", &self.kind)
            .field("declared", &self.declared)
            .finish()
    }
}

impl ConnZone {
    fn new(kind: KeyKind, declared: u64) -> Self {
        Self {
            kind,
            declared,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn declared(&self) -> u64 {
        self.declared
    }

    pub(crate) fn key_kind(&self) -> &'static str {
        self.kind.name()
    }

    /// Сколько слотов сейчас занято для этого клиента. Сам ключ/IP не
    /// возвращается и не логируется.
    pub(crate) fn active(&self, ip: IpAddr) -> u64 {
        let key = self.key(ip);
        lock(&self.slots).get(&key).copied().unwrap_or(0)
    }

    fn key(&self, ip: IpAddr) -> String {
        address_key(self.kind, ip)
    }
}

pub struct ReqZone {
    kind: KeyKind,
    declared: u64,
    rate: i64,
    slots: Mutex<HashMap<String, ReqSlot>>,
}

struct ReqSlot {
    excess: i64,
    last: Instant,
}

impl std::fmt::Debug for ReqZone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ReqZone")
            .field("kind", &self.kind)
            .field("declared", &self.declared)
            .field("rate", &self.rate)
            .finish()
    }
}

impl ReqZone {
    fn new(kind: KeyKind, declared: u64, rate: i64) -> Self {
        Self {
            kind,
            declared,
            rate,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn declared(&self) -> u64 {
        self.declared
    }

    pub(crate) fn key_kind(&self) -> &'static str {
        self.kind.name()
    }

    pub(crate) fn rate(&self) -> i64 {
        self.rate
    }
}

pub enum ReqPause {
    Go,
    Wait(Duration),
}

struct ConnLease {
    zone: Arc<ConnZone>,
    key: String,
}

impl Drop for ConnLease {
    fn drop(&mut self) {
        let mut slots = lock(&self.zone.slots);
        let Some(count) = slots.get_mut(&self.key) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            slots.remove(&self.key);
        }
    }
}

#[derive(Default)]
pub struct SlotGuard {
    leases: Vec<ConnLease>,
}

impl SlotGuard {
    pub fn is_empty(&self) -> bool {
        self.leases.is_empty()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

fn address_key(kind: KeyKind, ip: IpAddr) -> String {
    match kind {
        KeyKind::Text => ip.to_string(),
        KeyKind::Binary => match ip {
            IpAddr::V4(addr) => format!("4:{:08x}", u32::from(addr)),
            IpAddr::V6(addr) => format!("6:{:032x}", u128::from(addr)),
        },
    }
}

/// Берёт слот в каждой зоне. При отказе уже взятые слоты отпускаются вместе с guard.
pub fn acquire_conn(access: &Access, ip: IpAddr) -> Result<SlotGuard, ()> {
    let mut guard = SlotGuard::default();
    for limit in &access.conn {
        let key = limit.zone.key(ip);
        let mut slots = lock(&limit.zone.slots);
        let count = slots.get(&key).copied().unwrap_or(0);
        let over = count >= limit.limit;
        if over && !access.conn_dry_run {
            return Err(());
        }
        if !slots.contains_key(&key) && slots.len() >= MAX_ZONE_KEYS {
            return Err(());
        }
        *slots.entry(key.clone()).or_insert(0) = count.saturating_add(1);
        drop(slots);
        guard.leases.push(ConnLease {
            zone: Arc::clone(&limit.zone),
            key,
        });
    }
    Ok(guard)
}

/// Дырявое ведро. `Err` — отказ без учёта этого запроса. Пауза не длиннее секунды.
pub fn charge_req(access: &Access, ip: IpAddr) -> Result<Vec<Duration>, ()> {
    let mut waits = Vec::new();
    for limit in &access.req {
        match charge_one(limit, ip)? {
            ReqPause::Go => {}
            ReqPause::Wait(pause) => waits.push(pause),
        }
    }
    Ok(waits)
}

fn charge_one(limit: &ReqLimit, ip: IpAddr) -> Result<ReqPause, ()> {
    let key = address_key(limit.zone.kind, ip);
    let burst = i64::from(limit.burst).saturating_mul(1000);
    let now = Instant::now();
    let mut slots = lock(&limit.zone.slots);
    if let Some(slot) = slots.get_mut(&key) {
        let elapsed =
            i64::try_from(now.saturating_duration_since(slot.last).as_millis()).unwrap_or(i64::MAX);
        let leaked = limit.zone.rate.saturating_mul(elapsed) / 1000;
        let excess = slot.excess.saturating_sub(leaked).saturating_add(1000);
        if excess > burst {
            return Err(());
        }
        let delay_ms = if excess == 0 || limit.nodelay {
            0
        } else if limit.zone.rate <= 0 {
            return Err(());
        } else {
            excess.saturating_mul(1000) / limit.zone.rate
        };
        if delay_ms > i64::try_from(MAX_DELAY.as_millis()).unwrap_or(1000) {
            return Err(());
        }
        slot.excess = excess;
        slot.last = now;
        if delay_ms == 0 {
            Ok(ReqPause::Go)
        } else {
            Ok(ReqPause::Wait(Duration::from_millis(delay_ms as u64)))
        }
    } else {
        if slots.len() >= MAX_ZONE_KEYS {
            return Err(());
        }
        slots.insert(
            key,
            ReqSlot {
                excess: 0,
                last: now,
            },
        );
        Ok(ReqPause::Go)
    }
}

pub fn client_ip(peer: IpAddr, real: &RealIp, headers: &HeaderMap) -> IpAddr {
    if real.from.is_empty() || !real.from.iter().any(|net| net.contains(peer)) {
        return peer;
    }
    let Some(addrs) = header_addrs(headers, real.header) else {
        return peer;
    };
    if addrs.is_empty() {
        return peer;
    }
    if !real.recursive {
        return addrs[addrs.len() - 1];
    }
    for addr in addrs.iter().rev() {
        if !real.from.iter().any(|net| net.contains(*addr)) {
            return *addr;
        }
    }
    peer
}

fn header_addrs(headers: &HeaderMap, which: RealHeader) -> Option<Vec<IpAddr>> {
    let name = match which {
        RealHeader::XRealIp => "x-real-ip",
        RealHeader::XForwardedFor => "x-forwarded-for",
    };
    let mut out = Vec::new();
    let mut seen = false;
    for value in headers.get_all(name) {
        seen = true;
        let text = value.to_str().ok()?;
        if which == RealHeader::XRealIp {
            out.push(parse_ip_token(text.trim())?);
            continue;
        }
        for part in text.split(',') {
            let part = part.trim();
            if part.is_empty() {
                continue;
            }
            out.push(parse_ip_token(part)?);
        }
    }
    if !seen {
        return None;
    }
    Some(out)
}

fn parse_ip_token(text: &str) -> Option<IpAddr> {
    let text = text.trim();
    if text.is_empty() || text.contains('/') {
        return None;
    }
    let text = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text);
    text.parse().ok()
}

pub fn rules_allow(rules: &[Rule], ip: IpAddr) -> Option<bool> {
    if rules.is_empty() {
        return None;
    }
    for rule in rules {
        let hit = match &rule.target {
            Target::All => true,
            Target::Net(net) => net.contains(ip),
        };
        if hit {
            return Some(rule.allow);
        }
    }
    Some(true)
}

pub fn basic_ok(auth: &BasicAuth, headers: &HeaderMap) -> bool {
    let Some(value) = headers.get(header::AUTHORIZATION) else {
        return false;
    };
    let Ok(text) = value.to_str() else {
        return false;
    };
    let Some((_, token)) = split_basic(text) else {
        return false;
    };
    if token.len() > MAX_BASIC_TOKEN {
        return false;
    }
    let Some(raw) = base64_decode(token) else {
        return false;
    };
    if raw.len() > MAX_BASIC_TOKEN {
        return false;
    }
    let Ok(pair) = std::str::from_utf8(&raw) else {
        return false;
    };
    let Some((user, password)) = pair.split_once(':') else {
        let _ = sha1(pair.as_bytes());
        return false;
    };
    if password.len() > MAX_PASSWORD_LEN {
        return false;
    }
    let Some(found) = auth.users.iter().find(|item| item.name == user) else {
        let _ = sha1(password.as_bytes());
        return false;
    };
    found.credential.verify(password)
}

fn split_basic(text: &str) -> Option<(&str, &str)> {
    let (scheme, token) = text.split_once(|ch: char| ch.is_whitespace())?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    Some((scheme, token))
}

pub fn load_users(path: &Path) -> Result<Vec<BasicUser>, String> {
    let file = std::fs::File::open(path)
        .map_err(|err| format!("не удалось прочитать {}: {err}", path.display()))?;
    let mut limited = std::io::Read::take(file, MAX_USER_FILE + 1);
    let mut buf = Vec::new();
    std::io::Read::read_to_end(&mut limited, &mut buf)
        .map_err(|err| format!("не удалось прочитать {}: {err}", path.display()))?;
    if buf.len() as u64 > MAX_USER_FILE {
        return Err(format!(
            "auth_basic_user_file больше 1m: {}",
            path.display()
        ));
    }
    parse_users(&buf)
}

fn parse_users(buf: &[u8]) -> Result<Vec<BasicUser>, String> {
    let text = String::from_utf8(buf.to_vec())
        .map_err(|_| "auth_basic_user_file: не utf-8".to_string())?;
    let mut users: Vec<BasicUser> = Vec::new();
    for line in text.split('\n') {
        let line = line.trim().trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.len() > MAX_USER_LINE {
            return Err("auth_basic_user_file: слишком длинная строка".into());
        }
        let Some((name, secret)) = line.split_once(':') else {
            return Err("auth_basic_user_file: строка".into());
        };
        if name.is_empty() || name.contains(':') {
            return Err("auth_basic_user_file: пользователь".into());
        }
        let credential = StoredHash::parse(secret).map_err(str::to_string)?;
        if let Some(existing) = users.iter_mut().find(|user| user.name == name) {
            existing.credential = credential;
        } else {
            users.push(BasicUser {
                name: name.to_string(),
                credential,
            });
        }
    }
    Ok(users)
}

fn sha1(data: &[u8]) -> [u8; 20] {
    let digest = ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data);
    let mut out = [0u8; 20];
    out.copy_from_slice(digest.as_ref());
    out
}

pub fn realm_ok(realm: &str) -> bool {
    realm
        .bytes()
        .all(|byte| (32..127).contains(&byte) && byte != b'"' && byte != b'\\')
}

pub fn www_authenticate(realm: &str) -> HeaderValue {
    let value = format!("Basic realm=\"{realm}\"");
    HeaderValue::from_str(&value).unwrap_or_else(|_| HeaderValue::from_static("Basic realm=\"\""))
}

pub fn parse_net(text: &str) -> Result<Net, ()> {
    let text = strip_brackets(text);
    if let Some((addr, prefix)) = text.rsplit_once('/') {
        let prefix: u8 = prefix.parse().map_err(|_| ())?;
        if let Ok(addr) = addr.parse::<Ipv4Addr>() {
            if prefix > 32 {
                return Err(());
            }
            return Ok(Net::V4 { addr, prefix });
        }
        if let Ok(addr) = strip_brackets(addr).parse::<Ipv6Addr>() {
            if prefix > 128 {
                return Err(());
            }
            return Ok(Net::V6 { addr, prefix });
        }
        return Err(());
    }
    if let Ok(addr) = text.parse::<Ipv4Addr>() {
        return Ok(Net::V4 { addr, prefix: 32 });
    }
    if let Ok(addr) = text.parse::<Ipv6Addr>() {
        return Ok(Net::V6 { addr, prefix: 128 });
    }
    Err(())
}

fn strip_brackets(text: &str) -> &str {
    text.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text)
}

pub fn parse_rate(text: &str) -> Result<i64, ()> {
    let Some(rest) = text
        .strip_suffix("r/s")
        .or_else(|| text.strip_suffix("r/m"))
    else {
        return Err(());
    };
    if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(());
    }
    let number: i64 = rest.parse().map_err(|_| ())?;
    if number <= 0 {
        return Err(());
    }
    if text.ends_with("r/s") {
        number.checked_mul(1000).ok_or(())
    } else {
        number
            .checked_mul(1000)
            .ok_or(())?
            .checked_div(60)
            .filter(|rate| *rate > 0)
            .ok_or(())
    }
}

pub(crate) fn base64_decode(input: &str) -> Option<Vec<u8>> {
    fn val(byte: u8) -> Option<u8> {
        match byte {
            b'A'..=b'Z' => Some(byte - b'A'),
            b'a'..=b'z' => Some(byte - b'a' + 26),
            b'0'..=b'9' => Some(byte - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let mut bytes: Vec<u8> = input
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    if bytes.is_empty() {
        return None;
    }
    let rem = bytes.len() % 4;
    if rem == 1 {
        return None;
    }
    if rem > 0 {
        bytes.extend(std::iter::repeat_n(b'=', 4 - rem));
    }
    let mut out = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let mut chunk = [0u8; 4];
        let mut pads = 0;
        for (slot, cell) in chunk.iter_mut().enumerate() {
            if index >= bytes.len() {
                if slot == 0 {
                    break;
                }
                return None;
            }
            let byte = bytes[index];
            index += 1;
            if byte == b'=' {
                if slot < 2 {
                    return None;
                }
                pads += 1;
            } else if pads > 0 {
                return None;
            } else {
                *cell = val(byte)?;
            }
        }
        if index < bytes.len() && pads > 0 {
            return None;
        }
        let packed = (u32::from(chunk[0]) << 18)
            | (u32::from(chunk[1]) << 12)
            | (u32::from(chunk[2]) << 6)
            | u32::from(chunk[3]);
        out.push((packed >> 16) as u8);
        if pads < 2 {
            out.push((packed >> 8) as u8);
        }
        if pads < 1 {
            out.push(packed as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
pub(crate) fn base64_encode(input: &[u8]) -> String {
    const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut index = 0;
    while index + 3 <= input.len() {
        let packed = (u32::from(input[index]) << 16)
            | (u32::from(input[index + 1]) << 8)
            | u32::from(input[index + 2]);
        for shift in [18, 12, 6, 0] {
            out.push(ALPHA[((packed >> shift) & 0x3f) as usize] as char);
        }
        index += 3;
    }
    let rest = input.len() - index;
    if rest == 1 {
        let packed = u32::from(input[index]) << 16;
        out.push(ALPHA[((packed >> 18) & 0x3f) as usize] as char);
        out.push(ALPHA[((packed >> 12) & 0x3f) as usize] as char);
        out.push('=');
        out.push('=');
    } else if rest == 2 {
        let packed = (u32::from(input[index]) << 16) | (u32::from(input[index + 1]) << 8);
        out.push(ALPHA[((packed >> 18) & 0x3f) as usize] as char);
        out.push(ALPHA[((packed >> 12) & 0x3f) as usize] as char);
        out.push(ALPHA[((packed >> 6) & 0x3f) as usize] as char);
        out.push('=');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn cidr_matches_family_only() {
        let v4 = parse_net("10.0.0.0/8").unwrap();
        assert!(v4.contains(ip("10.1.2.3")));
        assert!(!v4.contains(ip("11.0.0.1")));
        assert!(!v4.contains(ip("2001:db8::1")));
        let host = parse_net("127.0.0.1").unwrap();
        assert!(host.contains(ip("127.0.0.1")));
        assert!(!host.contains(ip("127.0.0.2")));
        let v6 = parse_net("2001:db8::/32").unwrap();
        assert!(v6.contains(ip("2001:db8::1")));
        assert!(!v6.contains(ip("2001:db9::1")));
    }

    #[test]
    fn sha_password_matches_and_other_schemes_hide_the_secret() {
        let hash = sha1(b"password");
        let line = format!("alice:{{SHA}}{}", base64_encode(&hash));
        let users = parse_users(line.as_bytes()).unwrap();
        assert_eq!(users[0].name, "alice");
        assert!(users[0].credential.verify("password"));
        assert!(!users[0].credential.verify("passwore"));
        let ssha = parse_users(b"alice:{SSHA}secretvalue\n").unwrap_err();
        assert!(ssha.contains("{SSHA}"), "{ssha}");
        assert!(!ssha.contains("secretvalue"), "{ssha}");
        let apr = parse_users(b"bob:$apr1$salt$hash\n").unwrap_err();
        assert!(apr.contains("apr1"), "{apr}");
        assert!(!apr.contains("salt"), "{apr}");
        assert!(!apr.contains("hash"), "{apr}");
        let plain = parse_users(b"carol:s3cret\n").unwrap_err();
        assert!(!plain.contains("s3cret"), "{plain}");
    }

    fn basic_headers(user: &str, password: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        let token = base64_encode(format!("{user}:{password}").as_bytes());
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {token}")).unwrap(),
        );
        headers
    }

    #[test]
    fn basic_ok_checks_sha_ssha_apr1_and_bcrypt() {
        let text = concat!(
            "# comment\n",
            "\n",
            "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\r\n",
            "bob:{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0\n",
            "carol:$apr1$salt$Xxd1irWT9ycqoYxGFn4cb.\n",
            "dave:$2a$04$vxBN3WuUSxRJIlEEBgUH8OwzVLPFPehwntoBQZPVPjCJ15GS2Iez.\n",
            "erin:$2b$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6\n",
            "frank:$2y$04$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6\n",
        );
        let auth = BasicAuth {
            realm: "site".into(),
            users: Arc::new(parse_users(text.as_bytes()).unwrap()),
        };
        for name in ["alice", "bob", "carol", "dave", "erin", "frank"] {
            assert!(basic_ok(&auth, &basic_headers(name, "password")), "{name}");
            assert!(!basic_ok(&auth, &basic_headers(name, "passwore")), "{name}");
            assert!(!basic_ok(&auth, &HeaderMap::new()), "{name}");
        }
        assert!(!basic_ok(&auth, &basic_headers("mallory", "password")));
        let mut headers = basic_headers("alice", "password");
        headers.insert(header::AUTHORIZATION, HeaderValue::from_static("Bearer x"));
        assert!(!basic_ok(&auth, &headers));
        let mut headers = HeaderMap::new();
        let token = base64_encode(b"alicepassword");
        headers.insert(
            header::AUTHORIZATION,
            HeaderValue::from_str(&format!("Basic {token}")).unwrap(),
        );
        assert!(!basic_ok(&auth, &headers));
        assert!(!basic_ok(&auth, &basic_headers("alice", &"x".repeat(1025))));
    }

    #[test]
    fn user_file_skips_comments_and_bounds_lines_and_hashes() {
        let users = parse_users(
            b"# comment\n\n  alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=  \r\nbob:{SSHA}yI6cZwQadOA1e+/f+T+H3eCQQhRzYWx0\n",
        )
        .unwrap();
        assert_eq!(users.len(), 2);
        assert_eq!(users[0].name, "alice");
        assert_eq!(users[1].name, "bob");
        assert!(users[0].credential.verify("password"));
        assert!(users[1].credential.verify("password"));

        // Повтор имени перекрывает прежний хеш.
        let users = parse_users(
            b"alice:{SHA}AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nalice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
        )
        .unwrap();
        assert_eq!(users.len(), 1);
        assert!(users[0].credential.verify("password"));

        assert!(parse_users(b"alice\n").is_err());
        assert!(parse_users(b":{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n").is_err());
        let line = format!("alice:{}\n", "A".repeat(MAX_USER_LINE));
        let err = parse_users(line.as_bytes()).unwrap_err();
        assert!(err.contains("длинная"), "{err}");
        let secret = format!("A{}", "s3cret".repeat(100));
        let err = parse_users(format!("alice:{secret}\n").as_bytes()).unwrap_err();
        assert!(err.contains("длинный"), "{err}");
        assert!(!err.contains("s3cret"), "{err}");
    }

    #[test]
    fn conn_slot_drops_when_the_guard_is_dropped() {
        let zone = Arc::new(ConnZone::new(KeyKind::Binary, 1024));
        let access = Access {
            conn: vec![ConnLimit {
                zone: Arc::clone(&zone),
                limit: 1,
            }],
            ..Access::default()
        };
        let client = ip("1.2.3.4");
        assert_eq!(zone.key_kind(), "binary");
        assert_eq!(zone.active(client), 0);
        let held = acquire_conn(&access, client).unwrap();
        assert_eq!(zone.active(client), 1);
        assert!(acquire_conn(&access, client).is_err());
        assert_eq!(zone.active(client), 1);
        let other = ip("5.6.7.8");
        let other_guard = acquire_conn(&access, other).unwrap();
        assert_eq!(zone.active(other), 1);
        assert_eq!(zone.active(client), 1);
        drop(other_guard);
        assert_eq!(zone.active(other), 0);
        drop(held);
        assert_eq!(zone.active(client), 0);
        let held = acquire_conn(&access, client).unwrap();
        assert_eq!(zone.active(client), 1);
        drop(held);
        assert_eq!(zone.active(client), 0);
    }

    #[test]
    fn req_limits_one_key_and_rejects_a_long_delay() {
        let zone = Arc::new(ReqZone::new(KeyKind::Binary, 1024, 1000));
        let access = Access {
            req: vec![ReqLimit {
                zone: Arc::clone(&zone),
                burst: 0,
                nodelay: true,
            }],
            ..Access::default()
        };
        let a = ip("1.2.3.4");
        let b = ip("5.6.7.8");
        assert_eq!(zone.key_kind(), "binary");
        assert_eq!(zone.rate(), 1000);
        assert!(charge_req(&access, a).is_ok());
        assert!(charge_req(&access, a).is_err());
        assert!(charge_req(&access, b).is_ok());

        let slow = Arc::new(ReqZone::new(KeyKind::Text, 1024, 16));
        assert_eq!(slow.key_kind(), "text");
        assert_eq!(slow.rate(), 16);
        let delayed = Access {
            req: vec![ReqLimit {
                zone: slow,
                burst: 5,
                nodelay: false,
            }],
            ..Access::default()
        };
        assert!(charge_req(&delayed, a).is_ok());
        assert!(charge_req(&delayed, a).is_err());
    }

    #[test]
    fn dry_run_does_not_reject_the_extra_connection() {
        let zone = Arc::new(ConnZone::new(KeyKind::Binary, 1024));
        let access = Access {
            conn: vec![ConnLimit {
                zone: Arc::clone(&zone),
                limit: 1,
            }],
            conn_dry_run: true,
            ..Access::default()
        };
        let client = ip("1.2.3.4");
        let held = acquire_conn(&access, client).unwrap();
        assert!(acquire_conn(&access, client).is_ok());
        drop(held);
        let strict = Access {
            conn_dry_run: false,
            ..access
        };
        let held = acquire_conn(&strict, client).unwrap();
        assert!(acquire_conn(&strict, client).is_err());
        drop(held);
    }

    #[test]
    fn untrusted_peer_ignores_a_bad_header() {
        let real = RealIp {
            from: vec![parse_net("10.0.0.0/8").unwrap()],
            header: RealHeader::XForwardedFor,
            recursive: false,
        };
        let mut headers = HeaderMap::new();
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4"));
        assert_eq!(client_ip(ip("127.0.0.1"), &real, &headers), ip("127.0.0.1"));
        let trusted = RealIp {
            from: vec![parse_net("127.0.0.1").unwrap()],
            header: RealHeader::XForwardedFor,
            recursive: true,
        };
        headers.insert(
            "x-forwarded-for",
            HeaderValue::from_static("1.2.3.4, 10.0.0.8"),
        );
        let trusted = RealIp {
            from: vec![
                parse_net("127.0.0.1").unwrap(),
                parse_net("10.0.0.0/8").unwrap(),
            ],
            ..trusted
        };
        assert_eq!(
            client_ip(ip("127.0.0.1"), &trusted, &headers),
            ip("1.2.3.4")
        );
        headers.insert("x-forwarded-for", HeaderValue::from_static("1.2.3.4/32"));
        assert_eq!(
            client_ip(ip("127.0.0.1"), &trusted, &headers),
            ip("127.0.0.1")
        );
    }

    #[test]
    fn first_match_wins_and_no_match_allows() {
        let rules = vec![
            Rule {
                allow: false,
                target: Target::Net(parse_net("10.1.2.3").unwrap()),
            },
            Rule {
                allow: true,
                target: Target::Net(parse_net("10.1.0.0/16").unwrap()),
            },
        ];
        assert_eq!(rules_allow(&rules, ip("10.1.2.3")), Some(false));
        assert_eq!(rules_allow(&rules, ip("10.1.2.4")), Some(true));
        assert_eq!(rules_allow(&rules, ip("127.0.0.1")), Some(true));
        assert_eq!(rules_allow(&[], ip("127.0.0.1")), None);
    }

    #[test]
    fn limit_except_method_table_matches_nginx() {
        let mut mask = MethodMask::default();
        assert!(mask.insert_config("get"));
        assert!(mask.insert_config("POST"));
        mask.finish_config();
        assert!(mask.contains("GET"));
        assert!(mask.contains("HEAD"), "GET освобождает и HEAD");
        assert!(mask.contains("POST"));
        assert!(!mask.contains("PUT"));
        assert!(!mask.contains("get"), "метод запроса сравнивается точно");
        assert!(!mask.contains("TRACE"));
        assert!(!mask.contains("all"));
    }

    #[test]
    fn limit_except_head_without_get_does_not_exempt_head() {
        let mut mask = MethodMask::default();
        assert!(mask.insert_config("HEAD"));
        mask.finish_config();
        assert!(mask.is_empty());
        assert!(!mask.contains("HEAD"));
    }

    #[test]
    fn limit_except_accepts_known_names_case_insensitively_and_rejects_all() {
        let mut mask = MethodMask::default();
        assert!(mask.insert_config("pAtCh"));
        assert!(mask.insert_config("UNLOCK"));
        assert!(mask.insert_config("GET"));
        assert!(mask.insert_config("GET"), "повтор метода допустим");
        assert!(!mask.insert_config("all"));
        assert!(!mask.insert_config("TRACE"));
        assert!(!mask.insert_config("BREW"));
        mask.finish_config();
        assert!(mask.contains("PATCH"));
        assert!(mask.contains("HEAD"));
        assert!(!mask.contains("DELETE"));
    }

    #[test]
    fn limit_except_switches_only_unlisted_methods_and_keeps_outer_policy() {
        let mut mask = MethodMask::default();
        mask.insert_config("GET");
        mask.finish_config();
        let outer = Rule {
            allow: false,
            target: Target::All,
        };
        let inner = Rule {
            allow: true,
            target: Target::All,
        };
        let access = Access {
            rules: vec![outer.clone()],
            satisfy: Satisfy::Any,
            limit_except: Some(LimitExcept {
                methods: mask,
                rules: vec![inner.clone()],
                basic: None,
            }),
            ..Access::default()
        };
        let get = access.for_method("GET");
        assert_eq!(get.rules, vec![outer.clone()]);
        let head = access.for_method("HEAD");
        assert_eq!(head.rules, vec![outer.clone()]);
        let post = access.for_method("POST");
        assert_eq!(post.rules, vec![inner.clone()]);
        assert_eq!(post.satisfy, Satisfy::Any, "satisfy наследуется");
        assert!(post.limit_except.is_none());
        // Нижний регистр — не GET: для nginx это неизвестный метод, он
        // попадает под ограничения блока.
        assert_eq!(access.for_method("get").rules, vec![inner]);
    }

    #[test]
    fn one_gibibyte_zone_stores_the_size_not_a_buffer() {
        let mut zones = Zones::default();
        zones.insert_conn("big".into(), KeyKind::Binary, 1024 * 1024 * 1024);
        let zone = zones.conn("big").unwrap();
        assert_eq!(zone.declared(), 1024 * 1024 * 1024);
        assert!(lock(&zone.slots).is_empty());
    }
}
