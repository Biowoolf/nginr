//! Доступ: адрес, Basic, лимиты соединений и частоты, подмена адреса клиента.
//! Состояние зон живёт в процессе и не выделяет `size` байт заранее.

use std::borrow::Cow;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hyper::header::{self, HeaderMap, HeaderValue};

use crate::vars;

mod bcrypt;
mod blowfish;
mod password;

use password::{StoredHash, MAX_PASSWORD_LEN};

const MAX_ZONE_KEYS: usize = 100_000;
const MAX_USER_FILE: u64 = 1024 * 1024;
const MAX_BASIC_TOKEN: usize = 16 * 1024;
const MAX_USER_LINE: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Satisfy {
    All,
    Any,
}

/// Уровень записи в журнал для `limit_conn_log_level`/`limit_req_log_level`.
/// Набор уровней как в nginx: info, notice, warn, error. В `tracing`
/// notice сводится к INFO.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LogLevel {
    Info,
    Notice,
    Warn,
    #[default]
    Error,
}

/// Записывает сообщение о превышении лимита на заданном уровне.
fn log_limit(level: LogLevel, message: String) {
    match level {
        LogLevel::Info | LogLevel::Notice => tracing::info!("{message}"),
        LogLevel::Warn => tracing::warn!("{message}"),
        LogLevel::Error => tracing::error!("{message}"),
    }
}

/// Задержанные запросы nginx пишет на уровень ниже отказов
/// (info остаётся info).
fn delayed_log_level(level: LogLevel) -> LogLevel {
    match level {
        LogLevel::Info => LogLevel::Info,
        LogLevel::Notice => LogLevel::Info,
        LogLevel::Warn => LogLevel::Notice,
        LogLevel::Error => LogLevel::Warn,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealHeader {
    XRealIp,
    XForwardedFor,
    /// Адрес из PROXY protocol заголовка этого TCP-соединения. Требует
    /// доверия по `set_real_ip_from` к реальному socket peer'у.
    ProxyProtocol,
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
        let ip = canonical_ip(ip);
        match (self, ip) {
            (Self::V4 { addr, prefix }, IpAddr::V4(ip)) => v4_match(ip, addr, prefix),
            (Self::V6 { addr, prefix }, IpAddr::V6(ip)) => v6_match(ip, addr, prefix),
            _ => false,
        }
    }
}

fn canonical_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        ip @ IpAddr::V4(_) => ip,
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
    /// `delay=N`: первые N избыточных запросов (в пределах burst) не
    /// задерживаются; последующие ждут (excess - delay) / rate.
    pub delay: u32,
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
    /// Уровень журнала превышения `limit_conn` (директива
    /// `limit_conn_log_level`, по умолчанию error).
    pub conn_log_level: LogLevel,
    pub req_status: u16,
    /// `limit_req_dry_run`: считать превышение и писать журнал, но не
    /// отклонять запрос и не спать.
    pub req_dry_run: bool,
    /// Уровень журнала превышения `limit_req` (директива
    /// `limit_req_log_level`, по умолчанию error).
    pub req_log_level: LogLevel,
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
            .field("conn_log_level", &self.conn_log_level)
            .field("req_log_level", &self.req_log_level)
            .field("req_dry_run", &self.req_dry_run)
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
            conn_log_level: LogLevel::default(),
            req_status: 503,
            req_dry_run: false,
            req_log_level: LogLevel::default(),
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
    pub fn insert_conn(&mut self, name: String, key: vars::Template, declared: u64) {
        self.conn
            .insert(name.clone(), Arc::new(ConnZone::new(name, key, declared)));
    }

    pub fn insert_req(&mut self, name: String, key: vars::Template, declared: u64, rate: i64) {
        self.req.insert(
            name.clone(),
            Arc::new(ReqZone::new(name, key, declared, rate)),
        );
    }

    pub fn conn(&self, name: &str) -> Option<Arc<ConnZone>> {
        self.conn.get(name).cloned()
    }

    pub fn req(&self, name: &str) -> Option<Arc<ReqZone>> {
        self.req.get(name).cloned()
    }
}

pub struct ConnZone {
    name: String,
    pub(crate) key: vars::Template,
    declared: u64,
    slots: Mutex<HashMap<String, u64>>,
}

impl std::fmt::Debug for ConnZone {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ConnZone")
            .field("name", &self.name)
            .field("key", &self.key)
            .field("declared", &self.declared)
            .finish()
    }
}

impl ConnZone {
    fn new(name: String, key: vars::Template, declared: u64) -> Self {
        Self {
            name,
            key,
            declared,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn declared(&self) -> u64 {
        self.declared
    }

    pub(crate) fn key_kind(&self) -> &'static str {
        self.key.limit_key_kind()
    }

    /// Сколько слотов сейчас занято для этого ключа. Сам ключ не
    /// возвращается и не логируется.
    pub(crate) fn active(&self, key: &str) -> u64 {
        lock(&self.slots).get(key).copied().unwrap_or(0)
    }
}

pub struct ReqZone {
    name: String,
    pub(crate) key: vars::Template,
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
            .field("name", &self.name)
            .field("key", &self.key)
            .field("declared", &self.declared)
            .field("rate", &self.rate)
            .finish()
    }
}

impl ReqZone {
    fn new(name: String, key: vars::Template, declared: u64, rate: i64) -> Self {
        Self {
            name,
            key,
            declared,
            rate,
            slots: Mutex::new(HashMap::new()),
        }
    }

    pub fn declared(&self) -> u64 {
        self.declared
    }

    pub(crate) fn key_kind(&self) -> &'static str {
        self.key.limit_key_kind()
    }

    pub(crate) fn rate(&self) -> i64 {
        self.rate
    }
}

enum ReqOutcome {
    Go,
    Wait(Duration),
    /// Запрос не прошёл бы лимит burst.
    Over,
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

/// Берёт слот в каждой зоне. `keys` — вычисленные по шаблону ключи зон в
/// порядке объявления (пустой ключ — зона пропускается, nginx-семантика:
/// ключ не вычислился, учёт не ведётся). При отказе уже взятые слоты
/// отпускаются вместе с guard. Превышение пишется в журнал на уровне
/// `limit_conn_log_level`; `limit_conn_dry_run` учитывает превышение, но
/// разрешает запрос.
pub fn acquire_conn(access: &Access, client: IpAddr, keys: &[String]) -> Result<SlotGuard, ()> {
    let mut guard = SlotGuard::default();
    for (limit, key) in access.conn.iter().zip(keys) {
        if key.is_empty() {
            continue;
        }
        let mut slots = lock(&limit.zone.slots);
        let count = slots.get(key).copied().unwrap_or(0);
        let over = count >= limit.limit;
        if over {
            let mut message = format!(
                "превышен лимит соединений, зона: {}, клиент: {client}",
                limit.zone.name
            );
            if access.conn_dry_run {
                message.push_str(" (dry run)");
            }
            log_limit(access.conn_log_level, message);
            if !access.conn_dry_run {
                return Err(());
            }
        }
        if !slots.contains_key(key) && slots.len() >= MAX_ZONE_KEYS {
            return Err(());
        }
        *slots.entry(key.clone()).or_insert(0) = count.saturating_add(1);
        drop(slots);
        guard.leases.push(ConnLease {
            zone: Arc::clone(&limit.zone),
            key: key.clone(),
        });
    }
    Ok(guard)
}

/// Дырявое ведро. `keys` — вычисленные ключи зон в порядке объявления
/// (пустой ключ — зона пропускается). `Err` — отказ без учёта этого
/// запроса; превышение пишется в журнал на уровне `limit_req_log_level`.
/// Пауза не ограничивается искусственным потолком: как в nginx, она
/// вычисляется из excess/rate и может быть больше секунды.
pub fn charge_req(access: &Access, client: IpAddr, keys: &[String]) -> Result<Vec<Duration>, ()> {
    let mut waits = Vec::new();
    for (limit, key) in access.req.iter().zip(keys) {
        if key.is_empty() {
            continue;
        }
        match charge_one(limit, key, access.req_dry_run) {
            ReqOutcome::Go => {}
            ReqOutcome::Wait(pause) => {
                let mut message = format!(
                    "задержка запроса, зона: {}, клиент: {client}",
                    limit.zone.name
                );
                if access.req_dry_run {
                    message.push_str(" (dry run)");
                }
                log_limit(delayed_log_level(access.req_log_level), message);
                if !access.req_dry_run {
                    waits.push(pause);
                }
            }
            ReqOutcome::Over => {
                let mut message = format!(
                    "превышен лимит запросов, зона: {}, клиент: {client}",
                    limit.zone.name
                );
                if access.req_dry_run {
                    message.push_str(" (dry run)");
                }
                log_limit(access.req_log_level, message);
                if !access.req_dry_run {
                    return Err(());
                }
            }
        }
    }
    Ok(waits)
}

fn charge_one(limit: &ReqLimit, key: &str, dry_run: bool) -> ReqOutcome {
    let burst = i64::from(limit.burst).saturating_mul(1000);
    let delay = i64::from(limit.delay).saturating_mul(1000);
    let now = Instant::now();
    let mut slots = lock(&limit.zone.slots);
    if let Some(slot) = slots.get_mut(key) {
        let elapsed =
            i64::try_from(now.saturating_duration_since(slot.last).as_millis()).unwrap_or(i64::MAX);
        let leaked = limit.zone.rate.saturating_mul(elapsed) / 1000;
        let excess = slot.excess.saturating_sub(leaked).saturating_add(1000);
        if excess > burst {
            if dry_run {
                // Сухой прогон учитывает превышение, чтобы состояние зоны
                // обновлялось так же, как при реальном отказе (mirror
                // limit_conn_dry_run).
                slot.excess = excess;
                slot.last = now;
            }
            return ReqOutcome::Over;
        }
        let delay_ms = if limit.nodelay || excess <= delay {
            0
        } else if limit.zone.rate <= 0 {
            return ReqOutcome::Over;
        } else {
            (excess - delay).saturating_mul(1000) / limit.zone.rate
        };
        slot.excess = excess;
        slot.last = now;
        if delay_ms == 0 {
            ReqOutcome::Go
        } else {
            ReqOutcome::Wait(Duration::from_millis(delay_ms as u64))
        }
    } else {
        if slots.len() >= MAX_ZONE_KEYS {
            return ReqOutcome::Over;
        }
        slots.insert(
            key.to_string(),
            ReqSlot {
                excess: 0,
                last: now,
            },
        );
        ReqOutcome::Go
    }
}

pub fn client_ip(peer: IpAddr, real: &RealIp, headers: &HeaderMap) -> IpAddr {
    let matched_peer = canonical_ip(peer);
    if real.from.is_empty() || !real.from.iter().any(|net| net.contains(matched_peer)) {
        return peer;
    }
    if real.header == RealHeader::ProxyProtocol {
        // В отличие от HTTP-заголовков PROXY protocol нельзя подделать на
        // уровне запроса: адрес взят из заголовка соединения. Он всё равно
        // применяется только для доверенного socket peer'а.
        return crate::server::proxy_protocol::current()
            .and_then(|info| info.source)
            .map(|source| source.ip())
            .unwrap_or(peer);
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

/// Порт `$remote_port` после realip. Для `real_ip_header proxy_protocol` nginx
/// берёт порт из заголовка (как и адрес) только у доверенного peer'а. Для
/// X-Real-IP/X-Forwarded-For существующий разбор заголовков порт не меняет.
pub fn client_port(peer: SocketAddr, real: &RealIp) -> u16 {
    if real.header != RealHeader::ProxyProtocol
        || real.from.is_empty()
        || !real
            .from
            .iter()
            .any(|net| net.contains(canonical_ip(peer.ip())))
    {
        return peer.port();
    }
    crate::server::proxy_protocol::current()
        .and_then(|info| info.source)
        .map(|source| source.port())
        .unwrap_or_else(|| peer.port())
}

fn header_addrs(headers: &HeaderMap, which: RealHeader) -> Option<Vec<IpAddr>> {
    let name = match which {
        RealHeader::XRealIp => "x-real-ip",
        RealHeader::XForwardedFor => "x-forwarded-for",
        RealHeader::ProxyProtocol => return None,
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
    text.parse().ok().map(canonical_ip)
}

pub fn rules_allow(rules: &[Rule], ip: IpAddr) -> Option<bool> {
    if rules.is_empty() {
        return None;
    }
    let ip = canonical_ip(ip);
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
    let Some(item) = auth.users.iter().find(|item| item.name == user) else {
        let dummy = format!("$2b$08${}", ".".repeat(53));
        if let Ok(hash) = StoredHash::parse(&dummy) {
            let _ = hash.verify(password);
        }
        return false;
    };
    item.credential.verify(password)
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
    fn ipv4_mapped_ipv6_matches_ipv4_and_real_ipv6_stays_ipv6() {
        let v4 = parse_net("10.0.0.0/8").unwrap();
        assert!(v4.contains(ip("::ffff:10.1.2.3")));
        assert!(!v4.contains(ip("::ffff:11.0.0.1")));
        let v6 = parse_net("2001:db8::/32").unwrap();
        assert!(!v6.contains(ip("::ffff:10.1.2.3")));
        assert!(v6.contains(ip("2001:db8::1")));
        assert!(!v4.contains(ip("2001:db8::1")));

        let rules = vec![Rule {
            allow: false,
            target: Target::Net(v4),
        }];
        assert_eq!(rules_allow(&rules, ip("::ffff:10.1.2.3")), Some(false));
        assert_eq!(rules_allow(&rules, ip("::ffff:11.0.0.1")), Some(true));
        assert_eq!(rules_allow(&rules, ip("2001:db8::1")), Some(true));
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
    fn basic_ok_verifies_only_the_requested_users_hash() {
        let text = concat!(
            "alice:{SHA}W6ph5Mm5Pz8GgiULbPgzG37mj9g=\n",
            "bob:$2b$16$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6\n",
        );
        let auth = BasicAuth {
            realm: "site".into(),
            users: Arc::new(parse_users(text.as_bytes()).unwrap()),
        };
        let started = Instant::now();
        assert!(basic_ok(&auth, &basic_headers("alice", "password")));
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "verified other users' hashes: {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn unknown_user_runs_configured_hash_verification_path() {
        let text = "alice:$2b$08$bg/u.WLXiP3Ges.APPpSu.3591ppTi4PWp1i9o2Z.es3tjCL/kdK6\n";
        let auth = BasicAuth {
            realm: "site".into(),
            users: Arc::new(parse_users(text.as_bytes()).unwrap()),
        };
        let mut unknown_min = Duration::MAX;
        let mut known_min = Duration::MAX;
        for _ in 0..2 {
            let started = Instant::now();
            assert!(!basic_ok(&auth, &basic_headers("mallory", "password")));
            unknown_min = unknown_min.min(started.elapsed());

            let started = Instant::now();
            assert!(!basic_ok(&auth, &basic_headers("alice", "wrong")));
            known_min = known_min.min(started.elapsed());
        }
        assert!(
            unknown_min * 100 >= known_min,
            "unknown={unknown_min:?} known={known_min:?}"
        );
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
        let template =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        let zone = Arc::new(ConnZone::new("conn".to_string(), template, 1024));
        let access = Access {
            conn: vec![ConnLimit {
                zone: Arc::clone(&zone),
                limit: 1,
            }],
            ..Access::default()
        };
        let client = ip("1.2.3.4");
        let client_key = client.to_string();
        assert_eq!(zone.active(&client_key), 0);
        let held = acquire_conn(&access, client, std::slice::from_ref(&client_key)).unwrap();
        assert_eq!(zone.active(&client_key), 1);
        assert!(acquire_conn(&access, client, std::slice::from_ref(&client_key)).is_err());
        assert_eq!(zone.active(&client_key), 1);
        let other = ip("5.6.7.8");
        let other_key = other.to_string();
        let other_guard = acquire_conn(&access, other, std::slice::from_ref(&other_key)).unwrap();
        assert_eq!(zone.active(&other_key), 1);
        assert_eq!(zone.active(&client_key), 1);
        drop(other_guard);
        assert_eq!(zone.active(&other_key), 0);
        drop(held);
        assert_eq!(zone.active(&client_key), 0);
        let held = acquire_conn(&access, client, std::slice::from_ref(&client_key)).unwrap();
        assert_eq!(zone.active(&client_key), 1);
        drop(held);
        assert_eq!(zone.active(&client_key), 0);
    }

    #[test]
    fn req_limits_one_key_and_returns_a_long_nginx_delay() {
        let template =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        let zone = Arc::new(ReqZone::new(
            "requests".to_string(),
            template.clone(),
            1024,
            1000,
        ));
        let access = Access {
            req: vec![ReqLimit {
                zone: Arc::clone(&zone),
                burst: 0,
                nodelay: true,
                delay: 0,
            }],
            ..Access::default()
        };
        let a = ip("1.2.3.4");
        let b = ip("5.6.7.8");
        let a_key = a.to_string();
        let b_key = b.to_string();
        assert_eq!(zone.rate(), 1000);
        assert!(charge_req(&access, a, std::slice::from_ref(&a_key)).is_ok());
        assert!(charge_req(&access, a, std::slice::from_ref(&a_key)).is_err());
        assert!(charge_req(&access, b, &[b_key]).is_ok());

        let slow = Arc::new(ReqZone::new("slow".to_string(), template, 1024, 16));
        assert_eq!(slow.rate(), 16);
        let delayed = Access {
            req: vec![ReqLimit {
                zone: slow,
                burst: 5,
                nodelay: false,
                delay: 0,
            }],
            ..Access::default()
        };
        assert!(charge_req(&delayed, a, std::slice::from_ref(&a_key)).is_ok());
        let waits = charge_req(&delayed, a, &[a_key]).unwrap();
        assert_eq!(waits.len(), 1);
        assert!(
            waits[0] >= Duration::from_secs(60),
            "rate=16/1000r/s, excess=1000 -> ~62.5s, получено {:?}",
            waits[0]
        );
        assert!(waits[0] <= Duration::from_millis(62_500), "{:?}", waits[0]);
    }

    fn template(text: &str) -> vars::Template {
        vars::parse_template(text, false, &std::collections::HashSet::new()).unwrap()
    }

    fn req_access(
        rate: i64,
        burst: u32,
        nodelay: bool,
        delay: u32,
        dry_run: bool,
    ) -> (Access, Arc<ReqZone>) {
        let zone = Arc::new(ReqZone::new(
            "requests".to_string(),
            template("$remote_addr"),
            1024,
            rate,
        ));
        let access = Access {
            req: vec![ReqLimit {
                zone: Arc::clone(&zone),
                burst,
                nodelay,
                delay,
            }],
            req_dry_run: dry_run,
            ..Access::default()
        };
        (access, zone)
    }

    #[test]
    fn limit_key_kind_is_binary_or_text_only_for_plain_address_variables() {
        assert_eq!(template("$binary_remote_addr").limit_key_kind(), "binary");
        assert_eq!(template("$remote_addr").limit_key_kind(), "text");
        assert_eq!(
            template("$remote_addr:$http_x_key").limit_key_kind(),
            "template"
        );
        assert_eq!(template("${http_x_key}").limit_key_kind(), "template");
        assert_eq!(template("literal").limit_key_kind(), "template");
        let mut zones = Zones::default();
        zones.insert_req("r".into(), template("$http_x_key"), 1024, 1000);
        zones.insert_conn("c".into(), template("$remote_addr"), 1024);
        assert_eq!(zones.req("r").unwrap().key_kind(), "template");
        assert_eq!(zones.conn("c").unwrap().key_kind(), "text");
    }

    #[test]
    fn req_delay_threshold_and_nodelay_follow_the_leaky_bucket() {
        let client = ip("1.2.3.4");
        let key = client.to_string();
        // delay=1: первые два запроса (новый слот и excess=1) без паузы,
        // третий (excess=2) ждёт (excess - delay) / rate ~= 1s.
        let (delayed, _) = req_access(1000, 2, false, 1, false);
        assert!(charge_req(&delayed, client, std::slice::from_ref(&key))
            .unwrap()
            .is_empty());
        assert!(charge_req(&delayed, client, std::slice::from_ref(&key))
            .unwrap()
            .is_empty());
        let waits = charge_req(&delayed, client, std::slice::from_ref(&key)).unwrap();
        assert_eq!(waits.len(), 1);
        assert!(waits[0] >= Duration::from_millis(300), "{:?}", waits);
        assert!(waits[0] <= Duration::from_millis(1000), "{:?}", waits);

        // delay=0 — это не nodelay: пауза начисляется уже второму запросу.
        let (default_delay, _) = req_access(1000, 2, false, 0, false);
        assert!(
            charge_req(&default_delay, client, std::slice::from_ref(&key))
                .unwrap()
                .is_empty()
        );
        let waits = charge_req(&default_delay, client, std::slice::from_ref(&key)).unwrap();
        assert_eq!(waits.len(), 1);
        assert!(waits[0] >= Duration::from_millis(400), "{:?}", waits);
        assert!(waits[0] <= Duration::from_millis(1000), "{:?}", waits);

        // nodelay не ждёт, но burst всё ещё ограничивает число запросов.
        let (instant, _) = req_access(1000, 2, true, 0, false);
        for _ in 0..3 {
            assert!(charge_req(&instant, client, std::slice::from_ref(&key))
                .unwrap()
                .is_empty());
        }
        assert!(charge_req(&instant, client, &[key]).is_err());
    }

    #[test]
    fn req_dry_run_updates_state_logs_once_and_never_rejects() {
        #[derive(Clone, Default)]
        struct Logs(Arc<Mutex<Vec<(tracing::Level, String)>>>);
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        impl tracing::Subscriber for Logs {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                if event.metadata().target() != "nginr::access" {
                    return;
                }
                let mut message = Message(String::new());
                event.record(&mut message);
                self.0
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push((*event.metadata().level(), message.0));
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }
        let logs = Logs::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let client = ip("1.2.3.4");
        let key = client.to_string();
        let (dry, zone) = req_access(1000, 0, true, 0, true);
        assert!(charge_req(&dry, client, std::slice::from_ref(&key))
            .unwrap()
            .is_empty());
        // Второй запрос превысил бы burst=0, но dry run его пропускает,
        // обновляя excess зоны.
        assert!(charge_req(&dry, client, std::slice::from_ref(&key))
            .unwrap()
            .is_empty());
        let excess = lock(&zone.slots).get(&key).map(|slot| slot.excess);
        assert!(excess.unwrap_or(0) >= 900, "{excess:?}");
        assert!(charge_req(&dry, client, std::slice::from_ref(&key))
            .unwrap()
            .is_empty());

        let events = logs.0.lock().unwrap().clone();
        assert_eq!(events.len(), 2, "{events:?}");
        for (level, message) in &events {
            assert_eq!(*level, tracing::Level::ERROR);
            assert!(message.contains("(dry run)"), "{message}");
            assert!(message.contains("requests"), "{message}");
        }

        // Обычный отказ логируется один раз и без пометки dry run.
        let (strict, _) = req_access(1000, 0, true, 0, false);
        assert!(charge_req(&strict, client, std::slice::from_ref(&key)).is_ok());
        assert!(charge_req(&strict, client, std::slice::from_ref(&key)).is_err());
        let events = logs.0.lock().unwrap().clone();
        assert_eq!(events.len(), 3, "{events:?}");
        assert_eq!(events[2].0, tracing::Level::ERROR);
        assert!(!events[2].1.contains("dry run"), "{:?}", events[2]);

        // dry run не спит даже тогда, когда обычный запрос был бы задержан;
        // сообщение о задержке пишется на уровень ниже отказа.
        logs.0.lock().unwrap().clear();
        let (slow, _) = req_access(1000, 1, false, 0, true);
        assert!(charge_req(&slow, client, std::slice::from_ref(&key))
            .unwrap()
            .is_empty());
        assert!(charge_req(&slow, client, &[key]).unwrap().is_empty());
        let events = logs.0.lock().unwrap().clone();
        assert_eq!(events.len(), 1, "{events:?}");
        assert_eq!(events[0].0, tracing::Level::WARN);
        assert!(events[0].1.contains("задержка"), "{:?}", events[0]);
        assert!(events[0].1.contains("(dry run)"), "{:?}", events[0]);
    }

    #[test]
    fn delayed_req_limit_logs_one_level_below_refusals() {
        #[derive(Clone, Default)]
        struct Logs(Arc<Mutex<Vec<(tracing::Level, String)>>>);
        struct Message(String);
        impl tracing::field::Visit for Message {
            fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
                if field.name() == "message" {
                    self.0 = format!("{value:?}");
                }
            }
        }
        impl tracing::Subscriber for Logs {
            fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _attributes: &tracing::span::Attributes<'_>) -> tracing::span::Id {
                tracing::span::Id::from_u64(1)
            }
            fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}
            fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {
            }
            fn event(&self, event: &tracing::Event<'_>) {
                if event.metadata().target() != "nginr::access" {
                    return;
                }
                let mut message = Message(String::new());
                event.record(&mut message);
                self.0
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push((*event.metadata().level(), message.0));
            }
            fn enter(&self, _span: &tracing::span::Id) {}
            fn exit(&self, _span: &tracing::span::Id) {}
        }
        let logs = Logs::default();
        let _guard = tracing::subscriber::set_default(logs.clone());
        let client = ip("1.2.3.4");
        let key = client.to_string();
        for (level, refuse, delayed) in [
            (LogLevel::Error, tracing::Level::ERROR, tracing::Level::WARN),
            (LogLevel::Warn, tracing::Level::WARN, tracing::Level::INFO),
            (LogLevel::Notice, tracing::Level::INFO, tracing::Level::INFO),
            (LogLevel::Info, tracing::Level::INFO, tracing::Level::INFO),
        ] {
            let (mut strict, _) = req_access(1000, 0, true, 0, false);
            strict.req_log_level = level;
            assert!(charge_req(&strict, client, std::slice::from_ref(&key)).is_ok());
            assert!(charge_req(&strict, client, std::slice::from_ref(&key)).is_err());
            let (mut wait, _) = req_access(1000, 1, false, 0, false);
            wait.req_log_level = level;
            assert!(charge_req(&wait, client, std::slice::from_ref(&key)).is_ok());
            assert_eq!(
                charge_req(&wait, client, std::slice::from_ref(&key))
                    .unwrap()
                    .len(),
                1
            );
            let events = logs.0.lock().unwrap().clone();
            assert_eq!(events.len(), 2, "{events:?}");
            assert_eq!(events[0].0, refuse, "{events:?}");
            assert!(events[0].1.contains("превышен"), "{events:?}");
            assert_eq!(events[1].0, delayed, "{events:?}");
            assert!(events[1].1.contains("задержка"), "{events:?}");
            logs.0.lock().unwrap().clear();
        }
    }

    #[test]
    fn empty_keys_skip_req_and_conn_accounting() {
        let client = ip("1.2.3.4");
        let (requests, req_zone) = req_access(1000, 0, true, 0, false);
        for _ in 0..3 {
            assert!(charge_req(&requests, client, &[String::new()])
                .unwrap()
                .is_empty());
        }
        assert!(lock(&req_zone.slots).is_empty());
        let mut zones = Zones::default();
        zones.insert_conn("c".into(), template("$http_x_key"), 1024);
        let zone = zones.conn("c").unwrap();
        let access = Access {
            conn: vec![ConnLimit {
                zone: Arc::clone(&zone),
                limit: 1,
            }],
            ..Access::default()
        };
        for _ in 0..3 {
            let guard = acquire_conn(&access, client, &[String::new()]).unwrap();
            assert!(guard.is_empty());
        }
        assert!(lock(&zone.slots).is_empty());
    }

    #[test]
    fn dry_run_does_not_reject_the_extra_connection() {
        let template =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        let zone = Arc::new(ConnZone::new("conn".to_string(), template, 1024));
        let access = Access {
            conn: vec![ConnLimit {
                zone: Arc::clone(&zone),
                limit: 1,
            }],
            conn_dry_run: true,
            ..Access::default()
        };
        let client = ip("1.2.3.4");
        let client_key = client.to_string();
        let held = acquire_conn(&access, client, std::slice::from_ref(&client_key)).unwrap();
        assert!(acquire_conn(&access, client, std::slice::from_ref(&client_key)).is_ok());
        drop(held);
        let strict = Access {
            conn_dry_run: false,
            ..access
        };
        let held = acquire_conn(&strict, client, std::slice::from_ref(&client_key)).unwrap();
        assert!(acquire_conn(&strict, client, &[client_key]).is_err());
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
        let template =
            crate::vars::parse_template("$remote_addr", false, &std::collections::HashSet::new())
                .unwrap();
        zones.insert_conn("big".into(), template, 1024 * 1024 * 1024);
        let zone = zones.conn("big").unwrap();
        assert_eq!(zone.declared(), 1024 * 1024 * 1024);
        assert!(lock(&zone.slots).is_empty());
    }
}
