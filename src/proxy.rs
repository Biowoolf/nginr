use std::collections::{HashMap, VecDeque};
use std::error::Error as StdError;
use std::future::Future;
use std::io::{self, ErrorKind, SeekFrom};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri, Version};
use hyper_util::rt::TokioIo;
use tokio::io::{
    AsyncRead, AsyncReadExt, AsyncSeekExt, AsyncWrite, AsyncWriteExt, BufReader, ReadBuf,
};
use tokio::net::TcpStream;
use tokio::time::{sleep, Sleep};

use crate::config::LocationKind;
use crate::http::{text_response, RespBody};
use crate::trace::{self, Span, SpanKind, TraceContext};
use crate::vars::Template;

/// Обратный прокси одного location. Тело запроса и ответ идут потоком.
#[derive(Debug, Clone)]
pub struct Proxy {
    pub target: Target,
    /// TLS-профиль обычного HTTP/1.1 upstream; `None` для `http://`.
    /// Собирается один раз при загрузке конфига и неизменяем.
    pub(crate) tls: Option<Arc<crate::tls::TlsClientProfile>>,
    pub uri: Option<String>,
    pub headers: Vec<SetHeader>,
    pub headers_custom: bool,
    pub hide: Vec<String>,
    pub connect_timeout: Duration,
    pub read_timeout: Duration,
    pub send_timeout: Duration,
    pub http_11: bool,
    pub next_error: bool,
    pub next_timeout: bool,
    pub next_non_idempotent: bool,
    pub next_status: Vec<u16>,
    pub host_label: String,
    pub cache: Option<Arc<CacheZone>>,
    pub cache_key: Template,
    pub cache_valid: Vec<CacheTime>,
    pub cache_valid_explicit: bool,
    pub cache_methods: Vec<Method>,
    pub stale_error: bool,
    pub stale_timeout: bool,
    pub mirror: Option<MirrorTo>,
    /// Общие на все клоны счётчики фаз обращений к апстриму.
    pub(crate) stats: Arc<ProxyStats>,
}

impl Proxy {
    /// Идентичность счётчиков: клоны Proxy (включая mirror) делят один Arc.
    pub(crate) fn stats_identity(&self) -> usize {
        Arc::as_ptr(&self.stats) as usize
    }

    /// Плоский снимок счётчиков фаз без адресов, имён и заголовков.
    pub(crate) fn progress_stats(&self) -> ProxyProgressSnapshot {
        self.stats.snapshot()
    }

    /// Ключ keepalive-пула: выбранный адрес плюс схема и полный TLS-профиль
    /// (id профиля покрывает версии, доверие/verifier, ALPN, SNI и mTLS;
    /// имя и флаги продублированы явно). Для plain HTTP профиль пустой.
    fn pool_key(&self, addr: SocketAddr) -> PoolKey {
        match &self.tls {
            Some(tls) => PoolKey {
                addr,
                secure: true,
                profile_id: tls.id,
                server_name: tls.name_label.clone(),
                verify: tls.verify,
                mtls: tls.mtls,
            },
            None => PoolKey {
                addr,
                secure: false,
                profile_id: 0,
                server_name: String::new(),
                verify: false,
                mtls: false,
            },
        }
    }
}

/// Куда отправить копию запроса. Свой `mirror` этой цели не выполняется.
pub struct MirrorDest {
    pub kind: LocationKind,
    pub proxy: Proxy,
    pub slice: u64,
    pub cache_key: Option<String>,
    pub raw: String,
    pub path: String,
}

#[derive(Debug, Clone)]
pub struct MirrorTo {
    pub uri: String,
    pub pass_body: bool,
}

#[derive(Debug, Clone)]
pub struct CacheTime {
    pub codes: Vec<u16>,
    pub any: bool,
    pub time: Duration,
}

/// Каталог кэша. `declared` (`keys_zone`) — ленивый бюджет PAYLOAD байт
/// горячего RAM-слоя: заранее память под него не выделяется.
#[derive(Debug)]
pub struct CacheZone {
    name: String,
    pub declared: u64,
    path: PathBuf,
    max_size: Option<u64>,
    inactive: Option<Duration>,
    levels: Vec<u8>,
    state: Mutex<CacheState>,
    ready: tokio::sync::OnceCell<()>,
}

/// Учёт файлов кэша в памяти. Под `state` выполняются только короткие
/// операции над этой таблицей, без файлового ввода-вывода и без `.await`.
#[derive(Debug, Default)]
struct CacheState {
    entries: HashMap<PathBuf, CachedFile>,
    total: u64,
    pending: u64,
    next_generation: u64,
    hot: HashMap<PathBuf, HotEntry>,
    hot_bytes: u64,
    tick: u64,
    hot_hits: u64,
    disk_hits: u64,
    hot_inserted: u64,
    hot_evicted: u64,
    hot_replaced: u64,
    hot_expired: u64,
}

#[derive(Debug, Clone, Copy)]
struct CachedFile {
    len: u64,
    modified: SystemTime,
    generation: u64,
}

#[derive(Debug)]
struct HotEntry {
    status: u16,
    fresh_until: u64,
    headers: HeaderMap,
    body: Bytes,
    body_len: u64,
    last_used: u64,
    accessed: SystemTime,
}

/// Верхний лимит одной горячей записи. Большие тела не кладём в RAM: они
/// читаются из cache-файла потоком.
const CACHE_HOT_MAX_ENTRY: u64 = 1024 * 1024;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct CacheStats {
    pub hot_hits: u64,
    pub disk_hits: u64,
    pub hot_inserted: u64,
    pub hot_evicted: u64,
    pub hot_replaced: u64,
    pub hot_expired: u64,
    pub hot_bytes: u64,
    pub hot_entries: u64,
    pub hot_budget: u64,
    pub hot_max_entry: u64,
}

/// Атомарные счётчики фаз обращений к апстриму одного прокси-локации.
/// Включены всегда: Relaxed-инкремент без блокировок и выделений памяти
/// дешевле, чем проверка глобального флага. Длительности — суммарные
/// микросекунды; сложение saturating, чтобы переполнение не обнулило счётчик.
#[derive(Debug, Default)]
pub(crate) struct ProxyStats {
    requests_total: AtomicU64,
    attempts_total: AtomicU64,
    retries_total: AtomicU64,
    connect_failures: AtomicU64,
    connect_timeouts: AtomicU64,
    send_failures: AtomicU64,
    send_timeouts: AtomicU64,
    responses_total: AtomicU64,
    connect_micros_total: AtomicU64,
    connect_count: AtomicU64,
    headers_micros_total: AtomicU64,
    headers_count: AtomicU64,
}

/// Плоский снимок счётчиков Proxy для периодического JSON. Без адресов.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub(crate) struct ProxyProgressSnapshot {
    /// Вызовы drive обычных клиентских запросов (mirror-хопы не считаются).
    /// Cache hit тоже входит: запрос дошёл до proxy, но не до апстрима.
    pub requests_total: u64,
    /// Вызовы send_once, включая повторы по next_upstream и mirror-хопы.
    pub attempts_total: u64,
    /// Фактически начатый повторный attempt после неудачи (next_upstream).
    pub retries_total: u64,
    /// Ошибка нового TCP connect или HTTP/1 handshake после него.
    pub connect_failures: u64,
    /// Таймаут нового TCP connect (proxy_connect_timeout).
    pub connect_timeouts: u64,
    /// Ошибка отправки запроса/получения заголовков (Attempt::SendReset).
    pub send_failures: u64,
    /// Таймаут до получения заголовков ответа (Attempt::SendTimeout).
    pub send_timeouts: u64,
    /// Получены заголовки ответа апстрима (Attempt::Response).
    pub responses_total: u64,
    /// Суммарное время new TCP connect: успех и неуспех; без reuse и handshake.
    pub connect_micros_total: u64,
    /// Число измеренных new TCP connect (успех и неуспех).
    pub connect_count: u64,
    /// Суммарное время от начала dispatch до заголовков ответа (успешные).
    pub headers_micros_total: u64,
    /// Число полученных заголовков ответа (равно responses_total).
    pub headers_count: u64,
}

impl ProxyStats {
    /// Saturating-инкремент: try_update, а не заворачивающийся fetch_add.
    fn add(counter: &AtomicU64, value: u64) {
        let _ = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |current| {
            Some(current.saturating_add(value))
        });
    }

    fn micros(started: Instant) -> u64 {
        u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX)
    }

    fn add_duration(total: &AtomicU64, count: &AtomicU64, started: Instant) -> u64 {
        let micros = Self::micros(started);
        Self::add(total, micros);
        Self::add(count, 1);
        micros
    }

    fn snapshot(&self) -> ProxyProgressSnapshot {
        ProxyProgressSnapshot {
            requests_total: self.requests_total.load(Ordering::Relaxed),
            attempts_total: self.attempts_total.load(Ordering::Relaxed),
            retries_total: self.retries_total.load(Ordering::Relaxed),
            connect_failures: self.connect_failures.load(Ordering::Relaxed),
            connect_timeouts: self.connect_timeouts.load(Ordering::Relaxed),
            send_failures: self.send_failures.load(Ordering::Relaxed),
            send_timeouts: self.send_timeouts.load(Ordering::Relaxed),
            responses_total: self.responses_total.load(Ordering::Relaxed),
            connect_micros_total: self.connect_micros_total.load(Ordering::Relaxed),
            connect_count: self.connect_count.load(Ordering::Relaxed),
            headers_micros_total: self.headers_micros_total.load(Ordering::Relaxed),
            headers_count: self.headers_count.load(Ordering::Relaxed),
        }
    }
}

impl CacheState {
    fn remove_hot(&mut self, path: &Path) -> bool {
        if let Some(old) = self.hot.remove(path) {
            self.hot_bytes = self.hot_bytes.saturating_sub(old.body_len);
            self.hot_replaced = self.hot_replaced.saturating_add(1);
            true
        } else {
            false
        }
    }

    /// Кладёт тело в горячий слой после успешной записи на диск или прогрева.
    /// `budget` — это PAYLOAD-байты (`keys_zone`), без заголовков и метаданных.
    /// Запись может вытеснить из RAM только другие записи, но не файлы на диске.
    fn insert_hot(
        &mut self,
        budget: u64,
        path: PathBuf,
        status: u16,
        fresh_until: u64,
        headers: HeaderMap,
        body: Bytes,
    ) {
        self.remove_hot(&path);
        let body_len = body.len() as u64;
        let limit = budget.min(CACHE_HOT_MAX_ENTRY);
        if budget == 0 || body_len > limit {
            return;
        }
        while self.hot_bytes.saturating_add(body_len) > budget {
            let Some(victim) = self
                .hot
                .iter()
                .min_by_key(|(_, entry)| entry.last_used)
                .map(|(path, _)| path.clone())
            else {
                break;
            };
            if let Some(old) = self.hot.remove(&victim) {
                self.hot_bytes = self.hot_bytes.saturating_sub(old.body_len);
                self.hot_evicted = self.hot_evicted.saturating_add(1);
            }
        }
        self.tick = self.tick.saturating_add(1);
        self.hot_bytes = self.hot_bytes.saturating_add(body_len);
        self.hot.insert(
            path,
            HotEntry {
                status,
                fresh_until,
                headers,
                body,
                body_len,
                last_used: self.tick,
                accessed: SystemTime::now(),
            },
        );
        self.hot_inserted = self.hot_inserted.saturating_add(1);
    }
}

impl CacheZone {
    pub(crate) fn open(
        name: String,
        declared: u64,
        path: PathBuf,
        max_size: Option<u64>,
        inactive: Option<Duration>,
        levels: Vec<u8>,
    ) -> Arc<Self> {
        Arc::new(Self {
            name,
            declared,
            path,
            max_size,
            inactive,
            levels,
            state: Mutex::new(CacheState::default()),
            ready: tokio::sync::OnceCell::new(),
        })
    }

    pub(crate) fn name(&self) -> &str {
        &self.name
    }

    fn hot_entry_limit(&self) -> u64 {
        self.declared.min(CACHE_HOT_MAX_ENTRY)
    }

    pub(crate) fn stats(&self) -> CacheStats {
        let state = lock(&self.state);
        CacheStats {
            hot_hits: state.hot_hits,
            disk_hits: state.disk_hits,
            hot_inserted: state.hot_inserted,
            hot_evicted: state.hot_evicted,
            hot_replaced: state.hot_replaced,
            hot_expired: state.hot_expired,
            hot_bytes: state.hot_bytes,
            hot_entries: state.hot.len() as u64,
            hot_budget: self.declared,
            hot_max_entry: self.hot_entry_limit(),
        }
    }

    fn log_stats(&self, event: &str) {
        if !tracing::enabled!(tracing::Level::DEBUG) {
            return;
        }
        let stats = self.stats();
        tracing::debug!(
            event,
            hot_hits = stats.hot_hits,
            disk_hits = stats.disk_hits,
            hot_inserted = stats.hot_inserted,
            hot_evicted = stats.hot_evicted,
            hot_replaced = stats.hot_replaced,
            hot_expired = stats.hot_expired,
            hot_bytes = stats.hot_bytes,
            hot_entries = stats.hot_entries,
            hot_budget = stats.hot_budget,
            hot_max_entry = stats.hot_max_entry,
            "cache stats"
        );
    }
}

pub(crate) fn default_cache_key() -> Template {
    let mut known = std::collections::HashSet::new();
    known.insert("proxy_host".to_string());
    crate::vars::parse_template("$scheme$proxy_host$request_uri", false, &known)
        .unwrap_or_else(|_| Template::literal(String::new()))
}

pub(crate) fn cache_methods(listed: &Option<Vec<String>>) -> Vec<Method> {
    let mut out = vec![Method::GET, Method::HEAD];
    if listed
        .as_ref()
        .is_some_and(|items| items.iter().any(|item| item == "POST"))
    {
        out.push(Method::POST);
    }
    out
}

#[derive(Debug, Clone)]
pub enum Target {
    Addr(SocketAddr),
    Group(Arc<Group>),
}

#[derive(Debug, Clone)]
pub struct Peer {
    pub addr: SocketAddr,
    pub weight: u32,
    pub max_fails: u32,
    pub fail_timeout: Duration,
    pub backup: bool,
    pub down: bool,
    pub route: Option<String>,
}

#[derive(Debug, Clone)]
pub struct SetHeader {
    pub name: String,
    pub value: HeaderVal,
}

#[derive(Debug, Clone)]
pub enum HeaderVal {
    Literal(String),
    ProxyHost,
    Host,
    RemoteAddr,
    Http(String),
    ForwardedFor,
}

#[derive(Debug)]
pub struct Group {
    peers: Vec<Peer>,
    keepalive: u32,
    balance: Balance,
    sticky: Option<Sticky>,
    inner: Mutex<Inner>,
    pool: Mutex<VecDeque<Idle>>,
}

#[derive(Debug, Clone)]
pub(crate) enum Balance {
    RoundRobin,
    Hash { key: HashKey, consistent: bool },
    IpHash,
    LeastConn,
    Random { two: RandomTwo },
    LeastTime { last_byte: bool, inflight: bool },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RandomTwo {
    No,
    Conn,
    Header,
    LastByte,
}

#[derive(Debug, Clone)]
pub(crate) enum HashKey {
    RequestUri,
    Uri,
    RemoteAddr,
    Arg(String),
}

#[derive(Debug, Clone)]
pub(crate) struct Sticky {
    pub(crate) name: String,
    pub(crate) max_age: Option<u64>,
    pub(crate) domain: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) httponly: bool,
    pub(crate) secure: bool,
    pub(crate) samesite: Option<String>,
}

#[derive(Debug)]
struct Inner {
    weights: Vec<i32>,
    fails: Vec<Fail>,
    conns: Vec<u32>,
    header_us: Vec<u64>,
    header_n: Vec<u32>,
    last_us: Vec<u64>,
    last_n: Vec<u32>,
    rng: u64,
}

#[derive(Debug)]
struct Fail {
    count: u32,
    until: Option<Instant>,
}

struct Idle {
    key: PoolKey,
    sender: hyper::client::conn::http1::SendRequest<ReqBody>,
}

impl std::fmt::Debug for Idle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Idle")
            .field("addr", &self.key.addr)
            .finish()
    }
}

/// Полный ключ переиспользуемого HTTP/1.1-соединения. TLS-профили с разным
/// доверием, именем, SNI, версиями или клиентским сертификатом не смешиваются;
/// plain HTTP и TLS на одном адресе — тоже.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PoolKey {
    addr: SocketAddr,
    secure: bool,
    profile_id: u64,
    server_name: String,
    verify: bool,
    mtls: bool,
}

impl Group {
    pub(crate) fn new(
        peers: Vec<Peer>,
        keepalive: u32,
        balance: Balance,
        sticky: Option<Sticky>,
    ) -> Arc<Self> {
        let count = peers.len();
        let seed = peers.iter().fold(0x9E37_79B9_7F4A_7C15u64, |acc, peer| {
            acc.wrapping_mul(31)
                .wrapping_add(u64::from(peer.addr.port()))
                .wrapping_add(crc32(peer.addr.ip().to_string().as_bytes()) as u64)
        });
        Arc::new(Self {
            peers,
            keepalive,
            balance,
            sticky,
            inner: Mutex::new(Inner {
                weights: vec![0; count],
                fails: (0..count)
                    .map(|_| Fail {
                        count: 0,
                        until: None,
                    })
                    .collect(),
                conns: vec![0; count],
                header_us: vec![0; count],
                header_n: vec![0; count],
                last_us: vec![0; count],
                last_n: vec![0; count],
                rng: seed,
            }),
            pool: Mutex::new(VecDeque::new()),
        })
    }

    fn pools(&self) -> bool {
        self.keepalive > 0
    }

    /// Живые адреса: сначала обычные, потом backup. Порядок — как в конфиге.
    pub(crate) fn live_addrs(&self) -> Vec<SocketAddr> {
        let mut primary = Vec::new();
        let mut backup = Vec::new();
        for peer in &self.peers {
            if peer.down {
                continue;
            }
            if peer.backup {
                backup.push(peer.addr);
            } else {
                primary.push(peer.addr);
            }
        }
        primary.extend(backup);
        primary
    }

    fn pick(
        self: &Arc<Self>,
        tried: &[usize],
        relaxed: &mut bool,
        key: &Pick<'_>,
    ) -> Option<ConnGuard> {
        let mut inner = lock(&self.inner);
        let index = select(self, &mut inner, tried, relaxed, key)?;
        inner.conns[index] = inner.conns[index].saturating_add(1);
        drop(inner);
        Some(ConnGuard {
            group: Arc::clone(self),
            index,
            started: Instant::now(),
            headers_seen: false,
        })
    }

    fn mark_fail(&self, index: usize) {
        let peer = &self.peers[index];
        if peer.max_fails == 0 {
            return;
        }
        let mut inner = lock(&self.inner);
        let fail = &mut inner.fails[index];
        fail.count += 1;
        if fail.count >= peer.max_fails {
            fail.count = 0;
            fail.until = Some(Instant::now() + peer.fail_timeout);
        }
    }

    fn mark_ok(&self, index: usize) {
        let mut inner = lock(&self.inner);
        inner.fails[index].count = 0;
        inner.fails[index].until = None;
    }

    fn acquire(&self, key: &PoolKey) -> Option<hyper::client::conn::http1::SendRequest<ReqBody>> {
        if self.keepalive == 0 {
            return None;
        }
        let mut pool = lock(&self.pool);
        while let Some(pos) = pool.iter().position(|idle| idle.key == *key) {
            let Some(idle) = pool.remove(pos) else {
                continue;
            };
            if !idle.sender.is_closed() && idle.sender.is_ready() {
                return Some(idle.sender);
            }
        }
        None
    }

    fn release(
        &self,
        key: PoolKey,
        sender: hyper::client::conn::http1::SendRequest<ReqBody>,
    ) -> bool {
        if self.keepalive == 0 || sender.is_closed() || !sender.is_ready() {
            return false;
        }
        let mut pool = lock(&self.pool);
        if pool.len() >= self.keepalive as usize {
            return false;
        }
        pool.push_back(Idle { key, sender });
        true
    }
}

fn choose(peers: &[Peer], inner: &mut Inner, tried: &[usize], backup: bool) -> Option<usize> {
    let now = Instant::now();
    let mut total = 0i32;
    let mut best: Option<usize> = None;
    let mut best_weight = i32::MIN;
    for (index, peer) in peers.iter().enumerate() {
        if tried.contains(&index) || peer.down || peer.backup != backup {
            continue;
        }
        if let Some(until) = inner.fails[index].until {
            if now < until {
                continue;
            }
            inner.fails[index].until = None;
            inner.fails[index].count = 0;
        }
        let weight = i32::try_from(peer.weight).unwrap_or(i32::MAX);
        inner.weights[index] += weight;
        total += weight;
        if best.is_none() || inner.weights[index] > best_weight {
            best = Some(index);
            best_weight = inner.weights[index];
        }
    }
    if let Some(index) = best {
        inner.weights[index] -= total;
    }
    best
}

struct Pick<'a> {
    client: IpAddr,
    path: &'a str,
    query: Option<&'a str>,
    cookie: Option<&'a str>,
}

struct ConnGuard {
    group: Arc<Group>,
    index: usize,
    started: Instant,
    headers_seen: bool,
}

impl ConnGuard {
    fn saw_headers(&mut self) {
        if self.headers_seen {
            return;
        }
        self.headers_seen = true;
        let micros = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
        self.group.observe(self.index, true, micros);
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        if self.headers_seen {
            let micros = u64::try_from(self.started.elapsed().as_micros()).unwrap_or(u64::MAX);
            self.group.observe(self.index, false, micros);
        }
        self.group.release_conn(self.index);
    }
}

fn select(
    group: &Group,
    inner: &mut Inner,
    tried: &[usize],
    relaxed: &mut bool,
    key: &Pick<'_>,
) -> Option<usize> {
    if let Some(index) = sticky_peer(group, inner, tried, key.cookie) {
        return Some(index);
    }
    if let Some(index) = method_peer(group, inner, tried, false, key) {
        return Some(index);
    }
    if let Some(index) = method_peer(group, inner, tried, true, key) {
        return Some(index);
    }
    if *relaxed {
        return None;
    }
    *relaxed = true;
    for fail in &mut inner.fails {
        fail.until = None;
        fail.count = 0;
    }
    method_peer(group, inner, tried, false, key)
        .or_else(|| method_peer(group, inner, tried, true, key))
}

fn method_peer(
    group: &Group,
    inner: &mut Inner,
    tried: &[usize],
    backup: bool,
    key: &Pick<'_>,
) -> Option<usize> {
    match &group.balance {
        Balance::RoundRobin => choose(&group.peers, inner, tried, backup),
        Balance::Hash {
            key: hash_key,
            consistent,
        } => {
            let eligible = eligible(&group.peers, inner, tried, backup);
            let material = hash_material(hash_key, key);
            let hash = crc32(material.as_bytes());
            if *consistent {
                consistent_peer(&group.peers, &eligible, hash)
            } else {
                by_weight(&group.peers, &eligible, hash)
            }
        }
        Balance::IpHash => {
            let eligible = eligible(&group.peers, inner, tried, backup);
            by_weight(&group.peers, &eligible, ip_hash(key.client))
        }
        Balance::LeastConn => {
            let eligible = eligible(&group.peers, inner, tried, backup);
            least_loaded(&group.peers, &eligible, |index| {
                u64::from(inner.conns[index])
            })
        }
        Balance::Random { two } => {
            let eligible = eligible(&group.peers, inner, tried, backup);
            random_peer(&group.peers, inner, &eligible, *two)
        }
        Balance::LeastTime {
            last_byte,
            inflight,
        } => {
            let eligible = eligible(&group.peers, inner, tried, backup);
            least_time_peer(&group.peers, inner, &eligible, *last_byte, *inflight)
        }
    }
}

fn sticky_peer(
    group: &Group,
    inner: &mut Inner,
    tried: &[usize],
    cookie: Option<&str>,
) -> Option<usize> {
    group.sticky.as_ref()?;
    let value = cookie?;
    let now = Instant::now();
    group.peers.iter().enumerate().find_map(|(index, peer)| {
        if tried.contains(&index) || peer.down || peer.backup || peer_id(peer) != value {
            return None;
        }
        if !fail_open(inner, index, now) {
            return None;
        }
        Some(index)
    })
}

fn eligible(peers: &[Peer], inner: &mut Inner, tried: &[usize], backup: bool) -> Vec<usize> {
    let now = Instant::now();
    peers
        .iter()
        .enumerate()
        .filter(|(index, peer)| {
            !tried.contains(index)
                && !peer.down
                && peer.backup == backup
                && fail_open(inner, *index, now)
        })
        .map(|(index, _)| index)
        .collect()
}

fn fail_open(inner: &mut Inner, index: usize, now: Instant) -> bool {
    if let Some(until) = inner.fails[index].until {
        if now < until {
            return false;
        }
        inner.fails[index].until = None;
        inner.fails[index].count = 0;
    }
    true
}

fn by_weight(peers: &[Peer], eligible: &[usize], hash: u32) -> Option<usize> {
    let total = eligible
        .iter()
        .map(|index| peers[*index].weight)
        .sum::<u32>();
    if total == 0 {
        return None;
    }
    let mut slot = hash % total;
    for index in eligible {
        let weight = peers[*index].weight;
        if slot < weight {
            return Some(*index);
        }
        slot -= weight;
    }
    eligible.last().copied()
}

fn consistent_peer(peers: &[Peer], eligible: &[usize], hash: u32) -> Option<usize> {
    let mut points = Vec::new();
    for index in eligible {
        let count = (peers[*index].weight as usize).clamp(1, 32);
        for point in 0..count {
            let mark = crc32(format!("{}#{point}", peers[*index].addr).as_bytes());
            points.push((mark, *index));
        }
    }
    if points.is_empty() {
        return None;
    }
    points.sort_by_key(|item| item.0);
    let pos = points
        .iter()
        .position(|(mark, _)| *mark >= hash)
        .unwrap_or(0);
    Some(points[pos].1)
}

fn least_loaded(peers: &[Peer], eligible: &[usize], load: impl Fn(usize) -> u64) -> Option<usize> {
    eligible.iter().copied().min_by(|left, right| {
        let left_score = load(*left).saturating_mul(u64::from(peers[*right].weight.max(1)));
        let right_score = load(*right).saturating_mul(u64::from(peers[*left].weight.max(1)));
        left_score.cmp(&right_score).then(left.cmp(right))
    })
}

fn least_time_peer(
    peers: &[Peer],
    inner: &Inner,
    eligible: &[usize],
    last_byte: bool,
    inflight: bool,
) -> Option<usize> {
    let unsampled: Vec<usize> = eligible
        .iter()
        .copied()
        .filter(|index| sample_count(inner, *index, last_byte) == 0)
        .collect();
    if !unsampled.is_empty() {
        return unsampled.first().copied();
    }
    least_loaded(peers, eligible, |index| {
        let mut time = sample_time(inner, index, last_byte).max(1);
        if inflight {
            time = time.saturating_mul(u64::from(inner.conns[index].saturating_add(1)));
        }
        time
    })
}

fn sample_count(inner: &Inner, index: usize, last_byte: bool) -> u32 {
    if last_byte {
        inner.last_n[index]
    } else {
        inner.header_n[index]
    }
}

fn sample_time(inner: &Inner, index: usize, last_byte: bool) -> u64 {
    if last_byte {
        inner.last_us[index]
    } else {
        inner.header_us[index]
    }
}

fn random_peer(
    peers: &[Peer],
    inner: &mut Inner,
    eligible: &[usize],
    two: RandomTwo,
) -> Option<usize> {
    let first = weighted_random(peers, inner, eligible)?;
    if two == RandomTwo::No || eligible.len() < 2 {
        return Some(first);
    }
    let rest: Vec<usize> = eligible
        .iter()
        .copied()
        .filter(|index| *index != first)
        .collect();
    let second = weighted_random(peers, inner, &rest).unwrap_or(first);
    let pair = [first, second];
    match two {
        RandomTwo::No => Some(first),
        RandomTwo::Conn => least_loaded(peers, &pair, |index| u64::from(inner.conns[index])),
        RandomTwo::Header => {
            if sample_count(inner, first, false) == 0 || sample_count(inner, second, false) == 0 {
                Some(first)
            } else {
                least_loaded(peers, &pair, |index| {
                    sample_time(inner, index, false).max(1)
                })
            }
        }
        RandomTwo::LastByte => {
            if sample_count(inner, first, true) == 0 || sample_count(inner, second, true) == 0 {
                Some(first)
            } else {
                least_loaded(peers, &pair, |index| sample_time(inner, index, true).max(1))
            }
        }
    }
}

fn weighted_random(peers: &[Peer], inner: &mut Inner, eligible: &[usize]) -> Option<usize> {
    let roll = xorshift(&mut inner.rng);
    by_weight(peers, eligible, roll)
}

fn xorshift(state: &mut u64) -> u32 {
    let mut x = *state;
    if x == 0 {
        x = 0x9E37_79B9_7F4A_7C15;
    }
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    (x >> 32) as u32
}

fn hash_material(key: &HashKey, pick: &Pick<'_>) -> String {
    match key {
        HashKey::RequestUri => match pick.query {
            Some(query) if !query.is_empty() => format!("{}?{query}", pick.path),
            _ => pick.path.to_string(),
        },
        HashKey::Uri => pick.path.to_string(),
        HashKey::RemoteAddr => pick.client.to_string(),
        HashKey::Arg(name) => query_arg(pick.query, name).unwrap_or_default(),
    }
}

fn query_arg(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == name).then(|| value.to_string())
    })
}

fn ip_hash(ip: IpAddr) -> u32 {
    let bytes: Vec<u8> = match ip {
        IpAddr::V4(ip) => ip.octets()[..3].to_vec(),
        IpAddr::V6(ip) => ip.octets().to_vec(),
    };
    let mut hash = 89u32;
    for byte in bytes {
        hash = hash.wrapping_mul(113).wrapping_add(u32::from(byte)) % 6271;
    }
    hash
}

fn peer_id(peer: &Peer) -> String {
    if let Some(route) = &peer.route {
        return route.clone();
    }
    format!("{:08x}", crc32(peer.addr.to_string().as_bytes()))
}

fn crc32(data: &[u8]) -> u32 {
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

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().find_map(|value| {
        let text = value.to_str().ok()?;
        text.split(';').find_map(|part| {
            let (key, raw) = part.trim().split_once('=')?;
            (key == name).then(|| raw.trim().to_string())
        })
    })
}

fn sticky_cookie(group: &Group, index: usize) -> Option<HeaderValue> {
    let sticky = group.sticky.as_ref()?;
    let peer = group.peers.get(index)?;
    let mut text = format!("{}={}", sticky.name, peer_id(peer));
    if let Some(path) = &sticky.path {
        text.push_str("; Path=");
        text.push_str(path);
    }
    if let Some(domain) = &sticky.domain {
        text.push_str("; Domain=");
        text.push_str(domain);
    }
    if let Some(max_age) = sticky.max_age {
        text.push_str("; Max-Age=");
        text.push_str(&max_age.to_string());
    }
    if sticky.httponly {
        text.push_str("; HttpOnly");
    }
    if sticky.secure {
        text.push_str("; Secure");
    }
    if let Some(samesite) = &sticky.samesite {
        text.push_str("; SameSite=");
        text.push_str(samesite);
    }
    HeaderValue::from_str(&text).ok()
}

fn blend(current: u64, count: u32, sample: u64) -> u64 {
    if count == 0 {
        sample
    } else {
        current.saturating_mul(3).saturating_add(sample) / 4
    }
}

impl Group {
    fn observe(&self, index: usize, header: bool, micros: u64) {
        let mut inner = lock(&self.inner);
        let sample = micros.max(1);
        if header {
            let count = inner.header_n[index];
            inner.header_us[index] = blend(inner.header_us[index], count, sample);
            inner.header_n[index] = count.saturating_add(1);
        } else {
            let count = inner.last_n[index];
            inner.last_us[index] = blend(inner.last_us[index], count, sample);
            inner.last_n[index] = count.saturating_add(1);
        }
    }

    fn release_conn(&self, index: usize) {
        let mut inner = lock(&self.inner);
        inner.conns[index] = inner.conns[index].saturating_sub(1);
    }
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}

#[derive(Clone)]
pub struct Ctx {
    pub peer: SocketAddr,
    pub max_body: u64,
    pub max_header: usize,
    pub cache_key: Option<String>,
    pub mirror_hop: bool,
    pub slice: u64,
}

enum Choice {
    Single(SocketAddr),
    Peer { group: Arc<Group>, index: usize },
}

impl Choice {
    fn addr(&self) -> SocketAddr {
        match self {
            Self::Single(addr) => *addr,
            Self::Peer { group, index } => group.peers[*index].addr,
        }
    }

    fn group(&self) -> Option<Arc<Group>> {
        match self {
            Self::Single(_) => None,
            Self::Peer { group, .. } => Some(Arc::clone(group)),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FailKind {
    Limit,
    Timeout,
    Reset,
}

#[derive(Debug)]
struct BodyFail(FailKind);

impl std::fmt::Display for BodyFail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self.0 {
            FailKind::Limit => "тело больше лимита",
            FailKind::Timeout => "таймаут",
            FailKind::Reset => "обрыв",
        })
    }
}

impl StdError for BodyFail {}

enum Attempt {
    Limit,
    ConnectTimeout,
    ConnectReset,
    SendTimeout,
    SendReset,
    Response(Box<Delivered>),
}

struct Delivered {
    response: Response<Incoming>,
    sender: hyper::client::conn::http1::SendRequest<ReqBody>,
    group: Option<Arc<Group>>,
    addr: SocketAddr,
    guard: Option<ConnGuard>,
    closer: Option<Shut>,
    trace: Option<AttemptTrace>,
}

struct Shut {
    shared: SharedUpstream,
    armed: bool,
}

impl Drop for Shut {
    fn drop(&mut self) {
        if self.armed {
            let waker = std::task::Waker::noop();
            let mut cx = Context::from_waker(waker);
            let _ = self.shared.poll_shutdown(&mut cx);
        }
    }
}

fn shut_upstream(shared: &SharedUpstream) {
    let waker = std::task::Waker::noop();
    let mut cx = Context::from_waker(waker);
    let _ = shared.poll_shutdown(&mut cx);
}

/// Общий владеемый транспорт upstream: plain TCP или TLS поверх него. `Shut`
/// держит клон и при необходимости шлёт close_notify через TLS-половину, а не
/// закрывает голый TCP под шифрованием.
#[derive(Clone)]
enum SharedUpstream {
    Plain(Arc<Mutex<TcpStream>>),
    Tls(Arc<Mutex<tokio_rustls::client::TlsStream<TcpStream>>>),
}

impl SharedUpstream {
    fn plain(stream: TcpStream) -> Self {
        Self::Plain(Arc::new(Mutex::new(stream)))
    }

    fn tls(stream: tokio_rustls::client::TlsStream<TcpStream>) -> Self {
        Self::Tls(Arc::new(Mutex::new(stream)))
    }

    fn poll_shutdown(&self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self {
            Self::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_shutdown(cx)
            }
            Self::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_shutdown(cx)
            }
        }
    }
}

struct SharedIo {
    shared: SharedUpstream,
}

impl AsyncRead for SharedIo {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &self.shared {
            SharedUpstream::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_read(cx, buf)
            }
            SharedUpstream::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_read(cx, buf)
            }
        }
    }
}

impl AsyncWrite for SharedIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &self.shared {
            SharedUpstream::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_write(cx, buf)
            }
            SharedUpstream::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_write(cx, buf)
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &self.shared {
            SharedUpstream::Plain(socket) => {
                let mut guard = socket.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_flush(cx)
            }
            SharedUpstream::Tls(stream) => {
                let mut guard = stream.lock().unwrap_or_else(|err| err.into_inner());
                Pin::new(&mut *guard).poll_flush(cx)
            }
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.shared.poll_shutdown(cx)
    }
}

pub async fn forward(
    mut request: Request<Incoming>,
    kind: &LocationKind,
    proxy: &Proxy,
    mirror: Option<MirrorDest>,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    if let Ok(Some(len)) = content_length(request.headers()) {
        if len > ctx.max_body {
            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    let upgrading = request.headers().contains_key(header::UPGRADE)
        && proxy
            .headers
            .iter()
            .any(|item| item.name.eq_ignore_ascii_case("upgrade"));
    let client_up = if upgrading {
        Some(hyper::upgrade::on(&mut request))
    } else {
        None
    };
    let method = request.method().clone();
    let query = request.uri().query().map(str::to_string);
    let raw = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());
    let client_path = request.uri().path().to_string();
    let (parts, incoming) = request.into_parts();
    let empty = request_is_empty(&parts.headers);
    let carry = if empty { None } else { Some(incoming) };
    drive(
        Drive {
            method,
            headers: parts.headers,
            query,
            raw,
            client_path,
            carry,
            replay: None,
            empty,
            client_up,
        },
        kind,
        proxy,
        mirror,
        ctx,
        decoded,
    )
    .await
}

pub async fn forward_empty(
    method: Method,
    path_and_query: &str,
    headers: HeaderMap,
    kind: &LocationKind,
    proxy: &Proxy,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    let client_path = path_and_query.split('?').next().unwrap_or("/").to_string();
    let query = path_and_query
        .split_once('?')
        .map(|(_, query)| query.to_string());
    drive(
        Drive {
            method,
            headers,
            query,
            raw: path_and_query.to_string(),
            client_path,
            carry: None,
            replay: None,
            empty: true,
            client_up: None,
        },
        kind,
        proxy,
        None,
        ctx,
        decoded,
    )
    .await
}

struct Drive {
    method: Method,
    headers: HeaderMap,
    query: Option<String>,
    raw: String,
    client_path: String,
    carry: Option<Incoming>,
    replay: Option<Bytes>,
    empty: bool,
    client_up: Option<hyper::upgrade::OnUpgrade>,
}

async fn drive(
    mut input: Drive,
    kind: &LocationKind,
    proxy: &Proxy,
    mirror: Option<MirrorDest>,
    ctx: Ctx,
    decoded: &str,
) -> Response<RespBody> {
    if !ctx.mirror_hop {
        ProxyStats::add(&proxy.stats.requests_total, 1);
    }
    let path = upstream_path(
        kind,
        proxy.uri.as_deref(),
        decoded,
        &input.raw,
        input.query.as_deref(),
    );
    if !ctx.mirror_hop {
        if let (Some(spec), Some(dest)) = (proxy.mirror.clone(), mirror) {
            let copy = if spec.pass_body && !input.empty {
                if let Some(incoming) = input.carry.take() {
                    match read_capped(incoming, ctx.max_body, proxy.send_timeout).await {
                        Ok(bytes) => {
                            let copy = bytes.clone();
                            input.empty = bytes.is_empty();
                            input.replay = Some(bytes);
                            copy
                        }
                        Err(FailKind::Limit) => {
                            return text_response(StatusCode::PAYLOAD_TOO_LARGE);
                        }
                        Err(FailKind::Timeout) => {
                            return text_response(StatusCode::GATEWAY_TIMEOUT);
                        }
                        Err(FailKind::Reset) => return text_response(StatusCode::BAD_GATEWAY),
                    }
                } else {
                    Bytes::new()
                }
            } else {
                Bytes::new()
            };
            spawn_mirror(&spec, &dest, &input, copy, &ctx);
        }
    }
    let slice_on = ctx.slice > 0 && input.method == Method::GET;
    let ranged;
    let upstream_headers = if slice_on {
        let mut headers = input.headers.clone();
        let end = ctx.slice.saturating_sub(1);
        if let Ok(value) = HeaderValue::from_str(&format!("bytes=0-{end}")) {
            headers.insert(header::RANGE, value);
        }
        ranged = headers;
        &ranged
    } else {
        &input.headers
    };
    let mut stale = None;
    if let Some(found) = lookup_cache(proxy, &ctx, &input.method, slice_on).await {
        if found.fresh {
            return response_from_cache(found, &input.method);
        }
        stale = Some(found);
    }
    let allows = allows_retry(proxy, &input.method);
    let mut tried = Vec::new();
    let mut single_used = false;
    let mut relaxed = false;
    let mut last_status: Option<Delivered> = None;
    let mut last_timeout = false;
    let mut attempted = false;
    let mut attempt_seq = 0u64;
    loop {
        let held = match &proxy.target {
            Target::Addr(addr) => {
                if single_used {
                    None
                } else {
                    single_used = true;
                    Some(Held {
                        choice: Choice::Single(*addr),
                        guard: None,
                    })
                }
            }
            Target::Group(group) => {
                let cookie = group
                    .sticky
                    .as_ref()
                    .and_then(|sticky| cookie_value(&input.headers, &sticky.name));
                let key = Pick {
                    client: ctx.peer.ip(),
                    path: &input.client_path,
                    query: input.query.as_deref(),
                    cookie: cookie.as_deref(),
                };
                group.pick(&tried, &mut relaxed, &key).map(|guard| {
                    tried.push(guard.index);
                    Held {
                        choice: Choice::Peer {
                            group: Arc::clone(group),
                            index: guard.index,
                        },
                        guard: Some(guard),
                    }
                })
            }
        };
        let Some(Held { choice, mut guard }) = held else {
            break;
        };
        if attempted {
            ProxyStats::add(&proxy.stats.retries_total, 1);
        }
        attempted = true;
        attempt_seq = attempt_seq.saturating_add(1);
        match send_once(
            Once {
                method: &input.method,
                headers: upstream_headers,
                path: &path,
                choice: &choice,
                attempt: attempt_seq,
            },
            &mut input.carry,
            input.replay.clone(),
            proxy,
            &ctx,
        )
        .await
        {
            Attempt::Limit => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
            Attempt::ConnectTimeout => {
                mark(&choice, false);
                last_timeout = true;
                if allows && proxy.next_timeout {
                    continue;
                }
                break;
            }
            Attempt::ConnectReset => {
                mark(&choice, false);
                last_timeout = false;
                if allows && proxy.next_error {
                    continue;
                }
                break;
            }
            Attempt::SendTimeout => {
                mark(&choice, false);
                last_timeout = true;
                if allows && proxy.next_timeout && input.empty {
                    continue;
                }
                break;
            }
            Attempt::SendReset => {
                mark(&choice, false);
                last_timeout = false;
                if allows && proxy.next_error && input.empty {
                    continue;
                }
                break;
            }
            Attempt::Response(delivered) => {
                let mut delivered = *delivered;
                if let Some(guard) = guard.as_mut() {
                    guard.saw_headers();
                }
                delivered.guard = guard;
                let status = delivered.response.status().as_u16();
                if allows && input.empty && proxy.next_status.contains(&status) {
                    mark(&choice, false);
                    last_status = Some(delivered);
                    last_timeout = false;
                    continue;
                }
                mark(&choice, true);
                if slice_on {
                    return finish_slice(
                        delivered,
                        proxy,
                        &ctx,
                        path,
                        input.headers.clone(),
                        attempt_seq,
                    )
                    .await;
                }
                return finish_response(
                    delivered,
                    proxy,
                    input.client_up.take(),
                    &input.method,
                    &ctx,
                )
                .await;
            }
        }
    }
    if let Some(delivered) = last_status {
        return finish_response(
            delivered,
            proxy,
            input.client_up.take(),
            &input.method,
            &ctx,
        )
        .await;
    }
    if let Some(found) = stale {
        let serve = if last_timeout {
            proxy.stale_timeout
        } else {
            proxy.stale_error
        };
        if serve {
            return response_from_cache(found, &input.method);
        }
    }
    text_response(if last_timeout {
        StatusCode::GATEWAY_TIMEOUT
    } else {
        StatusCode::BAD_GATEWAY
    })
}

struct Held {
    choice: Choice,
    guard: Option<ConnGuard>,
}

fn mark(choice: &Choice, ok: bool) {
    if let Choice::Peer { group, index } = choice {
        if ok {
            group.mark_ok(*index);
        } else {
            group.mark_fail(*index);
        }
    }
}

struct Once<'a> {
    method: &'a Method,
    headers: &'a HeaderMap,
    path: &'a str,
    choice: &'a Choice,
    attempt: u64,
}

struct AttemptTrace {
    span: Option<Span>,
    body: Option<Span>,
    /// Момент получения заголовков ответа: начало фазы тела для гистограммы.
    body_started: Option<Instant>,
    body_bytes: u64,
    reused: Option<bool>,
}

impl AttemptTrace {
    fn start(attempt: u64, addr: SocketAddr) -> Self {
        let mut span = trace::start_child("upstream.proxy.attempt", SpanKind::Client);
        span.set_i64("attempt", i64::try_from(attempt).unwrap_or(i64::MAX));
        if span.is_recording() {
            span.set_str("upstream.peer", proxy_host(addr));
        }
        Self {
            span: Some(span),
            body: None,
            body_started: None,
            body_bytes: 0,
            reused: None,
        }
    }

    fn child(&self, name: &'static str, kind: SpanKind) -> Span {
        match &self.span {
            Some(span) => span.start_child(name, kind),
            None => trace::start_child(name, kind),
        }
    }

    fn note_reused(&mut self, reused: bool) {
        self.reused = Some(reused);
    }

    /// W3C-контекст попытки для исходящих заголовков (`traceparent`,
    /// `tracestate`, `baggage`). `None` для выключенной трассировки или
    /// не-записываемого спана — тогда исходящие заголовки не трогаем.
    fn propagation_context(&self) -> Option<TraceContext> {
        let span = self.span.as_ref()?;
        if !span.is_recording() {
            return None;
        }
        let context = span.context();
        context.is_valid().then_some(context)
    }

    fn begin_body(&mut self) {
        self.body = Some(self.child("upstream.response_body", SpanKind::Client));
        self.body_started = Some(Instant::now());
    }

    fn add_body_bytes(&mut self, bytes: u64) {
        self.body_bytes = self.body_bytes.saturating_add(bytes);
    }

    fn finish_inner(
        &mut self,
        outcome: &'static str,
        error_kind: Option<&'static str>,
        release: Option<&'static str>,
    ) {
        if let Some(started) = self.body_started.take() {
            crate::metrics::observe_duration(crate::metrics::HistogramKind::ProxyBody, started);
        }
        if let (Some(release), Some(parent)) = (release, self.span.as_ref()) {
            let mut span = parent.start_child("upstream.release_connection", SpanKind::Client);
            if release == "error" {
                span.record_error(error_kind.unwrap_or("upstream_reset"));
            } else {
                span.set_outcome(release);
            }
            span.finish();
        }
        if let Some(mut body) = self.body.take() {
            if let Some(kind) = error_kind {
                body.record_error(kind);
            } else {
                body.set_outcome(outcome);
            }
            body.set_i64(
                "body_len",
                i64::try_from(self.body_bytes).unwrap_or(i64::MAX),
            );
            body.finish_with(outcome);
        }
        if let Some(mut span) = self.span.take() {
            span.set_bool("reused_connection", self.reused.unwrap_or(false));
            if let Some(kind) = error_kind {
                span.record_error(kind);
            } else {
                span.set_outcome(outcome);
            }
            span.finish_with(outcome);
        }
    }

    fn complete(self, release: &'static str) {
        let mut this = self;
        this.finish_inner("complete", None, Some(release));
    }

    fn error(self, kind: &'static str, release: Option<&'static str>) {
        let mut this = self;
        this.finish_inner("error", Some(kind), release);
    }

    fn aborted(self, release: Option<&'static str>) {
        let mut this = self;
        this.finish_inner("aborted", None, release);
    }
}

impl Drop for AttemptTrace {
    fn drop(&mut self) {
        if self.span.is_some() || self.body.is_some() {
            self.finish_inner("aborted", None, Some("closed"));
        }
    }
}

async fn send_once(
    once: Once<'_>,
    carry: &mut Option<Incoming>,
    replay: Option<Bytes>,
    proxy: &Proxy,
    ctx: &Ctx,
) -> Attempt {
    ProxyStats::add(&proxy.stats.attempts_total, 1);
    let Once {
        method,
        headers,
        path,
        choice,
        attempt,
    } = once;
    let addr = choice.addr();
    let group = choice.group();
    let mut trace = AttemptTrace::start(attempt, addr);
    let pool_key = proxy.pool_key(addr);
    let reusable = carry.is_none();
    if reusable && proxy.http_11 {
        if let Some(group) = &group {
            if let Some(sender) = group.acquire(&pool_key) {
                trace.note_reused(true);
                let result = dispatch(
                    sender,
                    Outgoing {
                        method,
                        headers,
                        proxy,
                        ctx,
                        path,
                        addr,
                        group: Some(Arc::clone(group)),
                    },
                    carry,
                    replay.clone(),
                    &mut trace,
                )
                .await;
                match result {
                    Attempt::SendReset | Attempt::SendTimeout => {}
                    other => return attach_attempt_result(other, trace),
                }
            }
        }
    }
    trace.note_reused(false);
    let mut connect = trace.child("upstream.connect", SpanKind::Client);
    let connect_started = Instant::now();
    // Один deadline на TCP connect и TLS handshake.
    let deadline = tokio::time::Instant::now() + proxy.connect_timeout;
    let connected = tokio::time::timeout_at(deadline, TcpStream::connect(addr)).await;
    let connect_micros = ProxyStats::add_duration(
        &proxy.stats.connect_micros_total,
        &proxy.stats.connect_count,
        connect_started,
    );
    crate::metrics::observe_micros(crate::metrics::HistogramKind::ProxyConnect, connect_micros);
    let stream = match connected {
        Ok(Ok(stream)) => {
            connect.finish();
            crate::http::disable_nagle(&stream);
            stream
        }
        Ok(Err(_)) => {
            connect.record_error("connect_reset");
            connect.finish_with("error");
            ProxyStats::add(&proxy.stats.connect_failures, 1);
            trace.error("connect_reset", None);
            return Attempt::ConnectReset;
        }
        Err(_) => {
            connect.record_error("timeout");
            connect.finish_with("error");
            ProxyStats::add(&proxy.stats.connect_timeouts, 1);
            trace.error("timeout", None);
            return Attempt::ConnectTimeout;
        }
    };
    let shared = match &proxy.tls {
        Some(profile) => {
            let mut handshake = trace.child("upstream.tls_handshake", SpanKind::Client);
            if handshake.is_recording() {
                handshake.set_bool("verify", profile.verify);
                handshake.set_bool("sni", profile.config.enable_sni);
                handshake.set_bool("mtls", profile.mtls);
            }
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&profile.config));
            match tokio::time::timeout_at(deadline, connector.connect(profile.name.clone(), stream))
                .await
            {
                Ok(Ok(tls)) => {
                    if handshake.is_recording() {
                        let connection = tls.get_ref().1;
                        handshake.set_str(
                            "version",
                            crate::tls::version_name(connection.protocol_version()),
                        );
                        handshake
                            .set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
                    }
                    handshake.finish();
                    SharedUpstream::tls(tls)
                }
                Ok(Err(_)) => {
                    handshake.record_error("tls");
                    handshake.finish_with("error");
                    ProxyStats::add(&proxy.stats.connect_failures, 1);
                    trace.error("tls", None);
                    return Attempt::ConnectReset;
                }
                Err(_) => {
                    handshake.record_error("timeout");
                    handshake.finish_with("error");
                    ProxyStats::add(&proxy.stats.connect_timeouts, 1);
                    trace.error("timeout", None);
                    return Attempt::ConnectTimeout;
                }
            }
        }
        None => SharedUpstream::plain(stream),
    };
    let io = TokioIo::new(SharedIo {
        shared: shared.clone(),
    });
    let mut builder = hyper::client::conn::http1::Builder::new();
    builder.max_buf_size(ctx.max_header.max(8 * 1024));
    let (sender, conn) = match builder.handshake::<_, ReqBody>(io).await {
        Ok(pair) => pair,
        Err(_) => {
            shut_upstream(&shared);
            ProxyStats::add(&proxy.stats.connect_failures, 1);
            trace.error("connect_reset", Some("error"));
            return Attempt::ConnectReset;
        }
    };
    tokio::spawn(async move {
        if let Err(err) = conn.with_upgrades().await {
            tracing::debug!(%err, "апстрим закрыт");
        }
    });
    let result = dispatch(
        sender,
        Outgoing {
            method,
            headers,
            proxy,
            ctx,
            path,
            addr,
            group,
        },
        carry,
        replay,
        &mut trace,
    )
    .await;
    match result {
        Attempt::Response(mut delivered) => {
            delivered.closer = Some(Shut {
                shared,
                armed: true,
            });
            delivered.trace = Some(trace);
            Attempt::Response(delivered)
        }
        other => {
            shut_upstream(&shared);
            let kind = match &other {
                Attempt::Limit => "limit",
                Attempt::ConnectTimeout => "timeout",
                Attempt::ConnectReset => "connect_reset",
                Attempt::SendTimeout => "send_timeout",
                Attempt::SendReset => "send_reset",
                Attempt::Response(_) => "internal",
            };
            trace.error(kind, Some("error"));
            other
        }
    }
}

fn attach_attempt_result(result: Attempt, trace: AttemptTrace) -> Attempt {
    match result {
        Attempt::Response(mut delivered) => {
            delivered.trace = Some(trace);
            Attempt::Response(delivered)
        }
        other => {
            let kind = match &other {
                Attempt::Limit => "limit",
                Attempt::ConnectTimeout => "timeout",
                Attempt::ConnectReset => "connect_reset",
                Attempt::SendTimeout => "send_timeout",
                Attempt::SendReset => "send_reset",
                Attempt::Response(_) => "internal",
            };
            trace.error(kind, Some("error"));
            other
        }
    }
}

struct Outgoing<'a> {
    method: &'a Method,
    headers: &'a HeaderMap,
    proxy: &'a Proxy,
    ctx: &'a Ctx,
    path: &'a str,
    addr: SocketAddr,
    group: Option<Arc<Group>>,
}

async fn dispatch(
    mut sender: hyper::client::conn::http1::SendRequest<ReqBody>,
    outgoing: Outgoing<'_>,
    carry: &mut Option<Incoming>,
    replay: Option<Bytes>,
    attempt: &mut AttemptTrace,
) -> Attempt {
    let headers_started = Instant::now();
    let mut send_headers = attempt.child("upstream.send_headers", SpanKind::Client);
    let Outgoing {
        method,
        headers,
        proxy,
        ctx,
        path,
        addr,
        group,
    } = outgoing;
    let (incoming, full) = if let Some(bytes) = replay {
        (None, Some(bytes))
    } else {
        (carry.take(), None)
    };
    let (left, exact) = if let Some(bytes) = &full {
        (bytes.len() as u64, true)
    } else {
        match &incoming {
            None => (0, true),
            Some(_) => body_budget(headers, ctx.max_body),
        }
    };
    let req_body = ReqBody {
        inner: incoming,
        full,
        left,
        exact,
        timeout: proxy.send_timeout,
        sleep: None,
    };
    let mut outgoing = match Request::builder()
        .method(method.clone())
        .uri(path_uri(path))
        .version(if proxy.http_11 {
            Version::HTTP_11
        } else {
            Version::HTTP_10
        })
        .body(req_body)
    {
        Ok(request) => request,
        Err(_) => {
            send_headers.record_error("bad_request");
            send_headers.finish_with("error");
            ProxyStats::add(&proxy.stats.send_failures, 1);
            return Attempt::SendReset;
        }
    };
    *outgoing.headers_mut() = outgoing_headers(headers, proxy, ctx);
    if let Some(trace_ctx) = attempt.propagation_context() {
        let outgoing_headers = outgoing.headers_mut();
        for (name, value) in [
            ("traceparent", Some(trace_ctx.traceparent())),
            ("tracestate", trace_ctx.tracestate.clone()),
            ("baggage", trace_ctx.baggage.clone()),
        ] {
            if let Some(value) = value {
                if let Ok(value) = HeaderValue::from_str(&value) {
                    outgoing_headers.insert(HeaderName::from_static(name), value);
                }
            }
        }
    }
    let response = sender.send_request(outgoing);
    send_headers.finish();
    let mut response_headers = attempt.child("upstream.response_headers", SpanKind::Client);
    match tokio::time::timeout(proxy.read_timeout, response).await {
        Err(_) => {
            response_headers.record_error("send_timeout");
            response_headers.finish_with("error");
            ProxyStats::add(&proxy.stats.send_timeouts, 1);
            Attempt::SendTimeout
        }
        Ok(Err(err)) => match classify(&err) {
            FailKind::Limit => {
                response_headers.record_error("limit");
                response_headers.finish_with("error");
                Attempt::Limit
            }
            FailKind::Timeout => {
                response_headers.record_error("send_timeout");
                response_headers.finish_with("error");
                ProxyStats::add(&proxy.stats.send_timeouts, 1);
                Attempt::SendTimeout
            }
            FailKind::Reset => {
                response_headers.record_error("send_reset");
                response_headers.finish_with("error");
                ProxyStats::add(&proxy.stats.send_failures, 1);
                Attempt::SendReset
            }
        },
        Ok(Ok(response)) => {
            response_headers.finish();
            let headers_micros = ProxyStats::add_duration(
                &proxy.stats.headers_micros_total,
                &proxy.stats.headers_count,
                headers_started,
            );
            crate::metrics::observe_micros(
                crate::metrics::HistogramKind::ProxyHeaders,
                headers_micros,
            );
            ProxyStats::add(&proxy.stats.responses_total, 1);
            attempt.begin_body();
            Attempt::Response(Box::new(Delivered {
                response,
                sender,
                group,
                addr,
                guard: None,
                closer: None,
                trace: None,
            }))
        }
    }
}

async fn finish_response(
    mut delivered: Delivered,
    proxy: &Proxy,
    client_up: Option<hyper::upgrade::OnUpgrade>,
    method: &Method,
    ctx: &Ctx,
) -> Response<RespBody> {
    if delivered.response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_up) = client_up {
            if let Some(mut shut) = delivered.closer.take() {
                shut.armed = false;
            }
            let upstream_up = hyper::upgrade::on(&mut delivered.response);
            let sender = delivered.sender;
            let guard = delivered.guard.take();
            if let Some(trace) = delivered.trace.take() {
                trace.complete("closed");
            }
            tokio::spawn(async move {
                let client = client_up.await;
                let upstream = upstream_up.await;
                drop(sender);
                if let (Ok(client), Ok(upstream)) = (client, upstream) {
                    let mut client = TokioIo::new(client);
                    let mut upstream = TokioIo::new(upstream);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
                drop(guard);
            });
            let headers = strip_response(delivered.response.headers(), &proxy.hide, true);
            let mut out = Response::new(empty_body());
            *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            *out.headers_mut() = headers;
            return out;
        }
    }
    let Delivered {
        response,
        sender,
        group,
        addr,
        guard,
        mut closer,
        trace,
    } = delivered;
    let left = content_length(response.headers()).ok().flatten();
    let headers = strip_response(response.headers(), &proxy.hide, false);
    let status = response.status();
    let recycle = match group {
        Some(group) if can_reuse(&response, proxy, &group) => {
            if let Some(shut) = closer.as_mut() {
                shut.armed = false;
            }
            Some(Recycle {
                sender: Some(sender),
                group,
                key: proxy.pool_key(addr),
            })
        }
        _ => {
            drop(sender);
            None
        }
    };
    let sticky = guard
        .as_ref()
        .and_then(|guard| sticky_cookie(&guard.group, guard.index));
    let body = UpstreamBody {
        inner: response.into_body(),
        timeout: proxy.read_timeout,
        sleep: None,
        left,
        recycle,
        guard,
        closer,
        trace,
    };
    let body = match cache_plan(proxy, ctx, method, status, &headers) {
        Some(plan) => StoreBody::new(body, plan).boxed(),
        None => body.boxed(),
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    if let Some(cookie) = sticky {
        out.headers_mut().append(header::SET_COOKIE, cookie);
    }
    out
}

fn can_reuse(response: &Response<Incoming>, proxy: &Proxy, group: &Group) -> bool {
    proxy.http_11
        && group.pools()
        && response.version() == Version::HTTP_11
        && response.status() != StatusCode::SWITCHING_PROTOCOLS
        && !connection_close(response.headers())
}

fn connection_close(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
}

fn empty_body() -> RespBody {
    http_body_util::Full::new(Bytes::new())
        .map_err(|err| match err {})
        .boxed()
}

fn allows_retry(proxy: &Proxy, method: &Method) -> bool {
    matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) || proxy.next_non_idempotent
}

fn request_is_empty(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return false;
    }
    matches!(content_length(headers), Ok(None) | Ok(Some(0)))
}

fn body_budget(headers: &HeaderMap, max_body: u64) -> (u64, bool) {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return (max_body, false);
    }
    match content_length(headers) {
        Ok(Some(len)) => (len, true),
        _ => (0, true),
    }
}

fn content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?;
    text.parse::<u64>().map(Some).map_err(|_| ())
}

fn classify(err: &hyper::Error) -> FailKind {
    let mut source = StdError::source(err);
    while let Some(item) = source {
        if let Some(fail) = item.downcast_ref::<BodyFail>() {
            return fail.0;
        }
        if let Some(io_err) = item.downcast_ref::<io::Error>() {
            if io_err.kind() == ErrorKind::TimedOut {
                return FailKind::Timeout;
            }
        }
        source = item.source();
    }
    if err.is_timeout() {
        FailKind::Timeout
    } else {
        FailKind::Reset
    }
}

fn path_uri(path: &str) -> Uri {
    path.parse().unwrap_or_else(|_| Uri::from_static("/"))
}

fn upstream_path(
    kind: &LocationKind,
    configured: Option<&str>,
    decoded: &str,
    raw: &str,
    query: Option<&str>,
) -> String {
    let Some(base) = configured else {
        return if raw.is_empty() {
            "/".to_string()
        } else {
            raw.to_string()
        };
    };
    let rest = match kind {
        LocationKind::Exact(_) => "",
        LocationKind::Prefix { path, .. } if path == "/" => decoded,
        LocationKind::Prefix { path, .. } if decoded == path => "",
        LocationKind::Prefix { path, .. } => decoded.strip_prefix(path.as_str()).unwrap_or(""),
        LocationKind::Regex { .. } => "",
    };
    let joined = join_uri(base, rest);
    match query {
        Some(query) if !query.is_empty() && !joined.contains('?') => format!("{joined}?{query}"),
        _ => joined,
    }
}

fn join_uri(base: &str, rest: &str) -> String {
    if rest.is_empty() {
        return if base.is_empty() {
            "/".to_string()
        } else {
            base.to_string()
        };
    }
    if base.ends_with('/') && rest.starts_with('/') {
        format!("{}{rest}", base.trim_end_matches('/'))
    } else if !base.ends_with('/') && !rest.starts_with('/') {
        format!("{base}/{rest}")
    } else {
        format!("{base}{rest}")
    }
}

fn outgoing_headers(client: &HeaderMap, proxy: &Proxy, ctx: &Ctx) -> HeaderMap {
    // HTTP Host/$proxy_host — логическая цель proxy_pass (или имя upstream-
    // группы), а не выбранный SocketAddr и не TLS-имя. SNI/проверка сертификата
    // считаются отдельно из TlsClientProfile.
    let host = proxy.host_label.clone();
    let mut headers = HeaderMap::new();
    let skip = hop_names(client);
    for (name, value) in client.iter() {
        if skip.contains(name) || name == header::TRANSFER_ENCODING || name == header::HOST {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    if proxy.headers_custom {
        for set in &proxy.headers {
            apply_set(&mut headers, set, &host, client, ctx);
        }
    } else if let Ok(value) = HeaderValue::from_str(&host) {
        headers.insert(header::HOST, value);
    }
    if !headers.contains_key(header::HOST) {
        if let Ok(value) = HeaderValue::from_str(&host) {
            headers.insert(header::HOST, value);
        }
    }
    let pool = match &proxy.target {
        Target::Group(group) => proxy.http_11 && group.pools(),
        Target::Addr(_) => false,
    };
    if pool {
        if connection_value_is(&headers, "close") {
            headers.remove(header::CONNECTION);
        }
    } else if !headers.contains_key(header::CONNECTION) {
        if let Ok(value) = HeaderValue::from_str("close") {
            headers.insert(header::CONNECTION, value);
        }
    }
    headers
}

fn connection_value_is(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(token))
}

fn apply_set(headers: &mut HeaderMap, set: &SetHeader, host: &str, client: &HeaderMap, ctx: &Ctx) {
    let Ok(name) = HeaderName::from_bytes(set.name.as_bytes()) else {
        return;
    };
    let text = match &set.value {
        HeaderVal::Literal(value) => value.clone(),
        HeaderVal::ProxyHost => host.to_string(),
        HeaderVal::Host => client
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or(host)
            .to_string(),
        HeaderVal::RemoteAddr => ctx.peer.ip().to_string(),
        HeaderVal::Http(header_name) => {
            let Ok(source) = HeaderName::from_bytes(header_name.as_bytes()) else {
                headers.remove(name);
                return;
            };
            match client.get(&source).and_then(|value| value.to_str().ok()) {
                Some(value) => value.to_string(),
                None => {
                    headers.remove(name);
                    return;
                }
            }
        }
        HeaderVal::ForwardedFor => {
            let ip = ctx.peer.ip().to_string();
            match client
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok())
            {
                Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
                _ => ip,
            }
        }
    };
    if text.is_empty()
        || text
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        headers.remove(name);
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&text) {
        headers.insert(name, value);
    }
}

fn strip_response(headers: &HeaderMap, hide: &[String], upgrade: bool) -> HeaderMap {
    let skip = hop_names(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
        if upgrade && (name == header::UPGRADE || name == header::CONNECTION) {
            out.append(name.clone(), value.clone());
            continue;
        }
        if skip.contains(name) {
            continue;
        }
        if hide
            .iter()
            .any(|item| item.eq_ignore_ascii_case(name.as_str()))
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

fn hop_names(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut names = vec![
        header::CONNECTION,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        HeaderName::from_static("proxy-connection"),
    ];
    if let Some(value) = headers.get(header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                if let Ok(name) = HeaderName::from_bytes(token.trim().as_bytes()) {
                    names.push(name);
                }
            }
        }
    }
    names
}

fn proxy_host(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(addr) => addr.to_string(),
        SocketAddr::V6(addr) => format!("[{}]:{}", addr.ip(), addr.port()),
    }
}

struct ReqBody {
    inner: Option<Incoming>,
    full: Option<Bytes>,
    left: u64,
    exact: bool,
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
}

impl Body for ReqBody {
    type Data = Bytes;
    type Error = BodyFail;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.full.take() {
            this.sleep = None;
            if data.is_empty() {
                return Poll::Ready(None);
            }
            if data.len() as u64 > this.left {
                return Poll::Ready(Some(Err(BodyFail(FailKind::Limit))));
            }
            this.left = this.left.saturating_sub(data.len() as u64);
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if this.exact && this.left == 0 {
            return Poll::Ready(None);
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(None);
        };
        if this.sleep.is_none() {
            this.sleep = Some(Box::pin(sleep(this.timeout)));
        }
        if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(Err(BodyFail(FailKind::Timeout))));
            }
        }
        match Pin::new(inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.sleep = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(_))) => {
                this.sleep = None;
                Poll::Ready(Some(Err(BodyFail(FailKind::Reset))))
            }
            Poll::Ready(Some(Ok(frame))) => {
                this.sleep = None;
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    if len > this.left {
                        return Poll::Ready(Some(Err(BodyFail(FailKind::Limit))));
                    }
                    this.left -= len;
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.full.is_none() && (self.inner.is_none() || (self.exact && self.left == 0))
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = hyper::body::SizeHint::new();
        if let Some(full) = &self.full {
            hint.set_exact(full.len() as u64);
            return hint;
        }
        if self.exact {
            hint.set_exact(self.left);
        } else {
            hint.set_upper(self.left);
        }
        hint
    }
}

struct Recycle {
    sender: Option<hyper::client::conn::http1::SendRequest<ReqBody>>,
    group: Arc<Group>,
    key: PoolKey,
}

struct UpstreamBody {
    inner: Incoming,
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
    left: Option<u64>,
    recycle: Option<Recycle>,
    guard: Option<ConnGuard>,
    closer: Option<Shut>,
    trace: Option<AttemptTrace>,
}

impl Drop for UpstreamBody {
    fn drop(&mut self) {
        // Тело без единого кадра (Content-Length: 0, HEAD, 204, 304) hyper не
        // опрашивает: poll_frame не вызывается и release() не срабатывает.
        // Если тело уже полностью прочитано, соединение чистое — в пул.
        if self.recycle.is_some() && self.inner.is_end_stream() {
            self.release();
        }
        self.guard.take();
        self.closer.take();
        if let Some(trace) = self.trace.take() {
            trace.aborted(Some("closed"));
        }
    }
}

impl UpstreamBody {
    fn release(&mut self) {
        let mut reused = false;
        if let Some(mut recycle) = self.recycle.take() {
            if let Some(sender) = recycle.sender.take() {
                reused = recycle.group.release(recycle.key, sender);
            }
        }
        if let Some(trace) = self.trace.take() {
            trace.complete(if reused { "reused" } else { "closed" });
        }
    }
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.sleep.is_none() {
            this.sleep = Some(Box::pin(sleep(this.timeout)));
        }
        if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                if let Some(trace) = this.trace.take() {
                    trace.error("timeout", Some("error"));
                }
                return Poll::Ready(Some(Err(io::Error::new(ErrorKind::TimedOut, "таймаут"))));
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.sleep = None;
                this.release();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                this.sleep = None;
                if let Some(data) = frame.data_ref() {
                    if let Some(trace) = this.trace.as_mut() {
                        trace.add_body_bytes(data.len() as u64);
                    }
                    if let Some(left) = this.left.as_mut() {
                        *left = left.saturating_sub(data.len() as u64);
                        if *left == 0 {
                            this.release();
                        }
                    }
                } else if frame.is_trailers() {
                    // Сервер hyper после кадра трейлеров очищает тело и больше его
                    // не опрашивает (не ждёт None), поэтому возвращаем соединение
                    // в пул здесь. Трейлеры по HTTP завершают сообщение.
                    this.release();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.sleep = None;
                let kind = if matches!(classify(&err), FailKind::Timeout) {
                    "timeout"
                } else {
                    "upstream_reset"
                };
                if let Some(trace) = this.trace.take() {
                    trace.error(kind, Some("error"));
                }
                Poll::Ready(Some(Err(io::Error::other(err))))
            }
        }
    }
}

fn spawn_mirror(spec: &MirrorTo, dest: &MirrorDest, input: &Drive, body: Bytes, ctx: &Ctx) {
    let mut headers = input.headers.clone();
    let replay = if spec.pass_body {
        body
    } else {
        headers.remove(header::TRANSFER_ENCODING);
        headers.insert(header::CONTENT_LENGTH, HeaderValue::from_static("0"));
        Bytes::new()
    };
    let empty = replay.is_empty();
    let method = input.method.clone();
    let query = input.query.clone();
    let raw = dest.raw.clone();
    let client_path = dest.path.clone();
    let kind = dest.kind.clone();
    let proxy = dest.proxy.clone();
    let decoded = dest.path.clone();
    let ctx = Ctx {
        peer: ctx.peer,
        max_body: ctx.max_body,
        max_header: ctx.max_header,
        cache_key: dest.cache_key.clone(),
        mirror_hop: true,
        slice: dest.slice,
    };
    let trace_context = trace::current();
    tokio::spawn(async move {
        let drive_input = Drive {
            method,
            headers,
            query,
            raw,
            client_path,
            carry: None,
            replay: Some(replay),
            empty,
            client_up: None,
        };
        let _ = with_optional_context(
            trace_context,
            drive(drive_input, &kind, &proxy, None, ctx, &decoded),
        )
        .await;
    });
}

async fn read_capped(mut incoming: Incoming, max: u64, limit: Duration) -> Result<Bytes, FailKind> {
    let read = async {
        let mut buf = Vec::new();
        while let Some(next) = incoming.frame().await {
            let frame = next.map_err(|_| FailKind::Reset)?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let next_len = buf.len() as u64 + data.len() as u64;
            if next_len > max {
                return Err(FailKind::Limit);
            }
            buf.extend_from_slice(&data);
        }
        Ok(Bytes::from(buf))
    };
    match tokio::time::timeout(limit, read).await {
        Ok(result) => result,
        Err(_) => Err(FailKind::Timeout),
    }
}

/// Тела до этого размера читаются одним `Bytes`, как раньше. Для больших
/// попаданий из файла читаются только заголовки entry, а тело уходит потоком
/// чанками по 64 КиБ. Порог совпадает с размером чанка: на один hit в памяти
/// остаётся не больше одного буфера независимо от размера объекта.
const CACHE_STREAM_THRESHOLD: u64 = 64 * 1024;
const CACHE_STREAM_CHUNK: usize = 64 * 1024;

enum FoundBody {
    Bytes(Bytes),
    File(BufReader<tokio::fs::File>),
}

struct Found {
    fresh: bool,
    status: u16,
    headers: HeaderMap,
    body: FoundBody,
    body_len: u64,
    source: FoundSource,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FoundSource {
    Hot,
    Disk,
}

/// Поток тела cache-файла. Читает из уже открытого handle и отдаёт ровно
/// `remaining` байт; преждевременный EOF или ошибка файла возвращается как
/// ошибка тела, а не как молчаливо укороченный ответ.
struct CacheFileBody {
    reader: BufReader<tokio::fs::File>,
    remaining: u64,
    buf: Vec<u8>,
}

impl CacheFileBody {
    fn new(reader: BufReader<tokio::fs::File>, len: u64) -> Self {
        Self {
            reader,
            remaining: len,
            buf: Vec::new(),
        }
    }
}

impl Body for CacheFileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.remaining == 0 {
            return Poll::Ready(None);
        }
        let want = this.remaining.min(CACHE_STREAM_CHUNK as u64) as usize;
        if this.buf.len() != want {
            this.buf.resize(want, 0);
        }
        let result = {
            let mut read_buf = ReadBuf::new(&mut this.buf);
            match Pin::new(&mut this.reader).poll_read(cx, &mut read_buf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(err)) => Err(err),
                Poll::Ready(Ok(())) => Ok(read_buf.filled().len()),
            }
        };
        match result {
            Err(err) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(err)))
            }
            Ok(0) => {
                this.remaining = 0;
                Poll::Ready(Some(Err(io::Error::new(
                    ErrorKind::UnexpectedEof,
                    "усечённое тело кэша",
                ))))
            }
            Ok(n) => {
                this.remaining = this.remaining.saturating_sub(n as u64);
                Poll::Ready(Some(Ok(Frame::data(Bytes::copy_from_slice(
                    &this.buf[..n],
                )))))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.remaining == 0
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = hyper::body::SizeHint::new();
        hint.set_exact(self.remaining);
        hint
    }
}

async fn lookup_cache(proxy: &Proxy, ctx: &Ctx, method: &Method, bypass: bool) -> Option<Found> {
    let zone = proxy.cache.as_ref()?;
    let mut span = trace::start_child("cache.lookup", SpanKind::Internal);
    if span.is_recording() {
        span.set_str("cache_zone", zone.name());
    }
    if bypass {
        span.finish_with("bypass");
        return None;
    }
    let Some(key) = ctx.cache_key.as_deref() else {
        span.finish_with("bypass");
        return None;
    };
    if !proxy.cache_methods.iter().any(|item| item == method) {
        span.finish_with("bypass");
        return None;
    }
    let found = zone.lookup(key, method != Method::HEAD).await;
    let outcome = match &found {
        None => "miss",
        Some(found) if !found.fresh => "stale",
        Some(found) if found.source == FoundSource::Hot => "hit_hot",
        Some(_) => "hit_disk",
    };
    if let Some(found) = &found {
        span.set_i64(
            "body_len",
            i64::try_from(found.body_len).unwrap_or(i64::MAX),
        );
    }
    span.finish_with(outcome);
    found
}

fn response_from_cache(found: Found, method: &Method) -> Response<RespBody> {
    let Found {
        fresh: _,
        status,
        headers,
        body,
        body_len,
        source: _,
    } = found;
    let body = if method == Method::HEAD {
        empty_body()
    } else {
        match body {
            FoundBody::Bytes(bytes) => full_bytes(bytes),
            FoundBody::File(reader) => CacheFileBody::new(reader, body_len).boxed(),
        }
    };
    let status = StatusCode::from_u16(status).unwrap_or(StatusCode::OK);
    let mut response = Response::new(body);
    *response.status_mut() = status;
    *response.headers_mut() = headers;
    if !response.headers().contains_key(header::CONTENT_LENGTH) {
        if let Ok(value) = HeaderValue::from_str(&body_len.to_string()) {
            response.headers_mut().insert(header::CONTENT_LENGTH, value);
        }
    }
    response
}

fn full_bytes(bytes: Bytes) -> RespBody {
    http_body_util::Full::new(bytes)
        .map_err(|err| match err {})
        .boxed()
}

struct CachePlan {
    zone: Arc<CacheZone>,
    key: String,
    ttl: Duration,
    headers: HeaderMap,
    status: u16,
}

fn cache_plan(
    proxy: &Proxy,
    ctx: &Ctx,
    method: &Method,
    status: StatusCode,
    headers: &HeaderMap,
) -> Option<CachePlan> {
    if !matches!(method, &Method::GET | &Method::POST) {
        return None;
    }
    if !proxy.cache_methods.iter().any(|item| item == method) {
        return None;
    }
    if uncacheable(headers) {
        return None;
    }
    let ttl = fresh_for(proxy, status.as_u16())?;
    Some(CachePlan {
        zone: Arc::clone(proxy.cache.as_ref()?),
        key: ctx.cache_key.clone()?,
        ttl,
        headers: headers.clone(),
        status: status.as_u16(),
    })
}

fn fresh_for(proxy: &Proxy, status: u16) -> Option<Duration> {
    if proxy.cache_valid_explicit {
        if let Some(rule) = proxy
            .cache_valid
            .iter()
            .rev()
            .find(|rule| rule.codes.contains(&status))
        {
            return Some(rule.time);
        }
        return proxy
            .cache_valid
            .iter()
            .rev()
            .find(|rule| rule.any)
            .map(|rule| rule.time);
    }
    if status == 200 || status == 301 {
        Some(Duration::from_secs(600))
    } else {
        None
    }
}

fn uncacheable(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::SET_COOKIE) {
        return true;
    }
    headers.get_all(header::CACHE_CONTROL).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(',').any(|part| {
                let token = part.split('=').next().unwrap_or("").trim();
                token.eq_ignore_ascii_case("no-store") || token.eq_ignore_ascii_case("private")
            })
        })
    })
}

const STREAM_WRITE_QUEUE: usize = 4;

struct StoreTrace {
    span: Option<Span>,
}

impl StoreTrace {
    fn start(zone: &str) -> Self {
        let mut span = trace::start_child("cache.store", SpanKind::Internal);
        if span.is_recording() {
            span.set_str("cache_zone", zone);
        }
        Self { span: Some(span) }
    }

    fn context(&self) -> Option<TraceContext> {
        self.span
            .as_ref()
            .filter(|span| span.is_recording())
            .map(Span::context)
    }

    fn finish(
        mut self,
        outcome: &'static str,
        error_kind: Option<&'static str>,
        body_len: Option<u64>,
        streamed: bool,
    ) {
        let Some(mut span) = self.span.take() else {
            return;
        };
        if let Some(kind) = error_kind {
            span.record_error(kind);
        } else {
            span.set_outcome(outcome);
        }
        if let Some(body_len) = body_len {
            span.set_i64("body_len", i64::try_from(body_len).unwrap_or(i64::MAX));
        }
        span.set_bool("streamed", streamed);
        span.finish_with(outcome);
    }
}

async fn with_optional_context<F: Future>(context: Option<TraceContext>, fut: F) -> F::Output {
    match context {
        Some(context) => trace::in_context(context, fut).await,
        None => fut.await,
    }
}

type StreamReserve =
    Pin<Box<dyn Future<Output = Result<tokio::sync::mpsc::OwnedPermit<Bytes>, ()>> + Send + Sync>>;

struct PendingStreamSend {
    frame: Frame<Bytes>,
    bytes: Bytes,
    wait: StreamReserve,
}

struct StreamStore {
    sender: Option<tokio::sync::mpsc::Sender<Bytes>>,
    handle: Option<tokio::task::JoinHandle<()>>,
    finalize: Arc<AtomicBool>,
    pending: Option<PendingStreamSend>,
    expected: Option<u64>,
    sent: u64,
}

impl StreamStore {
    fn finish(&mut self) -> Option<tokio::task::JoinHandle<()>> {
        self.finalize
            .store(true, std::sync::atomic::Ordering::Release);
        self.pending = None;
        self.sender.take();
        self.handle.take()
    }
}

fn reserve_stream_send(sender: &tokio::sync::mpsc::Sender<Bytes>) -> StreamReserve {
    let sender = sender.clone();
    Box::pin(async move { sender.reserve_owned().await.map_err(|_| ()) })
}

struct StreamFile {
    zone: Arc<CacheZone>,
    ticket: Option<StoreTicket>,
    file: Option<tokio::fs::File>,
    path: PathBuf,
    tmp: PathBuf,
    expected: Option<u64>,
    content_length_offset: Option<usize>,
    ttl_ms: u64,
    written: u64,
    tmp_active: bool,
}

impl Drop for StreamFile {
    fn drop(&mut self) {
        self.file.take();
        if self.tmp_active {
            self.tmp_active = false;
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let tmp = self.tmp.clone();
                runtime.spawn(async move {
                    let _ = tokio::fs::remove_file(&tmp).await;
                });
            }
        }
        self.ticket.take();
    }
}

struct StreamSetup {
    zone: Arc<CacheZone>,
    path: PathBuf,
    tmp: PathBuf,
    header: Vec<u8>,
    total_size: u64,
    expected: Option<u64>,
    content_length_offset: Option<usize>,
    ttl_ms: u64,
}

async fn prepare_stream_store(setup: StreamSetup) -> io::Result<StreamFile> {
    let StreamSetup {
        zone,
        path,
        tmp,
        header,
        total_size,
        expected,
        content_length_offset,
        ttl_ms,
    } = setup;
    zone.ensure_index().await;
    let mut ticket = zone.reserve_store(&path, total_size);
    for victim in ticket.take_victims() {
        let _ = tokio::fs::remove_file(&victim).await;
    }
    let Some(parent) = path.parent() else {
        return Err(io::Error::other("у cache-файла нет родителя"));
    };
    tokio::fs::create_dir_all(parent).await?;
    let mut file = match tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .await
    {
        Ok(file) => file,
        Err(err) => {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err(err);
        }
    };
    if let Err(err) = file.write_all(&header).await {
        drop(file);
        let _ = tokio::fs::remove_file(&tmp).await;
        return Err(err);
    }
    Ok(StreamFile {
        zone,
        ticket: Some(ticket),
        file: Some(file),
        path,
        tmp,
        expected,
        content_length_offset,
        ttl_ms,
        written: 0,
        tmp_active: true,
    })
}

#[allow(dead_code)]
async fn run_stream_store(
    setup: StreamSetup,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    finalize: Arc<AtomicBool>,
) {
    run_stream_store_traced(setup, rx, finalize, None).await;
}

#[derive(Clone, Copy)]
enum StreamStoreOutcome {
    Complete,
    Error(&'static str),
    Aborted,
}

async fn run_stream_store_traced(
    setup: StreamSetup,
    rx: tokio::sync::mpsc::Receiver<Bytes>,
    finalize: Arc<AtomicBool>,
    store_trace: Option<StoreTrace>,
) {
    let started = Instant::now();
    let (outcome, body_len) = run_stream_store_inner(setup, rx, finalize).await;
    crate::metrics::observe_duration(crate::metrics::HistogramKind::CacheStore, started);
    let Some(store_trace) = store_trace else {
        return;
    };
    match outcome {
        StreamStoreOutcome::Complete => {
            store_trace.finish("complete", None, body_len, true);
        }
        StreamStoreOutcome::Error(kind) => {
            store_trace.finish("error", Some(kind), body_len, true);
        }
        StreamStoreOutcome::Aborted => {
            store_trace.finish("aborted", None, body_len, true);
        }
    }
}

async fn run_stream_store_inner(
    setup: StreamSetup,
    mut rx: tokio::sync::mpsc::Receiver<Bytes>,
    finalize: Arc<AtomicBool>,
) -> (StreamStoreOutcome, Option<u64>) {
    let Ok(mut store) = prepare_stream_store(setup).await else {
        return (StreamStoreOutcome::Error("io"), None);
    };
    let mut fail = None;
    while let Some(bytes) = rx.recv().await {
        let next = store.written.saturating_add(bytes.len() as u64);
        if let Some(expected) = store.expected {
            if next > expected {
                fail = Some("limit");
                break;
            }
        } else {
            let cap = store.zone.max_size.unwrap_or(8 * 1024 * 1024);
            let Some(ticket) = store.ticket.as_ref() else {
                fail = Some("io");
                break;
            };
            if ticket.size.saturating_add(bytes.len() as u64) > cap {
                fail = Some("limit");
                break;
            }
            let victims = match store.ticket.as_mut() {
                Some(ticket) => match ticket.try_grow(bytes.len() as u64) {
                    Some(victims) => victims,
                    None => {
                        fail = Some("limit");
                        break;
                    }
                },
                None => {
                    fail = Some("io");
                    break;
                }
            };
            for victim in victims {
                let _ = tokio::fs::remove_file(&victim).await;
            }
        }
        let Some(file) = store.file.as_mut() else {
            fail = Some("io");
            break;
        };
        if file.write_all(&bytes).await.is_err() {
            fail = Some("io");
            break;
        }
        store.written = next;
    }
    if let Some(kind) = fail {
        store.file.take();
        return (StreamStoreOutcome::Error(kind), Some(store.written));
    }
    let complete = match store.expected {
        Some(expected) => store.written == expected,
        None => true,
    };
    if !finalize.load(std::sync::atomic::Ordering::Acquire) || !complete {
        store.file.take();
        return (StreamStoreOutcome::Aborted, Some(store.written));
    }
    let rewrite = {
        let Some(file) = store.file.as_mut() else {
            return (StreamStoreOutcome::Error("io"), Some(store.written));
        };
        let mut good = true;
        if let Some(offset) = store.content_length_offset {
            let Ok(offset) = u64::try_from(offset) else {
                return (StreamStoreOutcome::Error("io"), Some(store.written));
            };
            let digits = format!("{:020}", store.written);
            good = digits.len() == 20
                && file.seek(SeekFrom::Start(offset)).await.is_ok()
                && file.write_all(digits.as_bytes()).await.is_ok();
        }
        if good {
            let fresh = now_ms().saturating_add(store.ttl_ms).to_le_bytes();
            good =
                file.seek(SeekFrom::Start(6)).await.is_ok() && file.write_all(&fresh).await.is_ok();
        }
        good
    };
    if !rewrite {
        store.file.take();
        return (StreamStoreOutcome::Error("io"), Some(store.written));
    }
    store.file.take();
    if rename_over(&store.tmp, &store.path).await.is_err() {
        return (StreamStoreOutcome::Error("io"), Some(store.written));
    }
    store.tmp_active = false;
    let Some(ticket) = store.ticket.take() else {
        return (StreamStoreOutcome::Error("io"), Some(store.written));
    };
    let cleanup = ticket.commit(SystemTime::now());
    {
        let mut state = lock(&store.zone.state);
        state.remove_hot(&store.path);
    }
    for victim in cleanup {
        let _ = tokio::fs::remove_file(&victim).await;
    }
    store.zone.log_stats("store_stream");
    (StreamStoreOutcome::Complete, Some(store.written))
}

struct StoreBody {
    inner: UpstreamBody,
    plan: Option<CachePlan>,
    store_trace: Option<StoreTrace>,
    stream: Option<StreamStore>,
    buf: Vec<u8>,
    need: Option<u64>,
    seen: u64,
    ended: bool,
    done: bool,
    write: Option<tokio::task::JoinHandle<()>>,
    held: Option<Frame<Bytes>>,
}

impl StoreBody {
    fn new(inner: UpstreamBody, plan: CachePlan) -> Self {
        let need = inner.left;
        let store_trace = Some(StoreTrace::start(plan.zone.name()));
        let mut body = Self {
            inner,
            plan: Some(plan),
            store_trace,
            stream: None,
            buf: Vec::new(),
            need,
            seen: 0,
            ended: false,
            done: false,
            write: None,
            held: None,
        };
        if need == Some(0) {
            body.commit();
        } else if let Some(len) = need {
            let stream = body
                .plan
                .as_ref()
                .is_some_and(|plan| len > plan.zone.hot_entry_limit());
            if stream {
                body.start_stream(Some(len));
            }
        } else {
            body.start_stream(None);
        }
        body
    }

    fn finish_store(
        &mut self,
        outcome: &'static str,
        error_kind: Option<&'static str>,
        body_len: Option<u64>,
        streamed: bool,
    ) {
        if let Some(store_trace) = self.store_trace.take() {
            store_trace.finish(outcome, error_kind, body_len, streamed);
        }
    }

    fn start_stream_fail(&mut self, kind: &'static str) -> bool {
        self.plan = None;
        self.finish_store("error", Some(kind), None, true);
        false
    }

    fn start_stream(&mut self, body_len: Option<u64>) -> bool {
        let Some(plan) = self.plan.as_ref() else {
            return false;
        };
        let zone = Arc::clone(&plan.zone);
        let key = plan.key.clone();
        let status = plan.status;
        let ttl = plan.ttl;
        let mut headers = plan.headers.clone();
        headers.remove(header::TRANSFER_ENCODING);
        let extra = u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX);
        let fresh = now_ms().saturating_add(extra);
        let cap = zone.max_size.unwrap_or(8 * 1024 * 1024);
        let (header, total_size, content_length_offset) = if let Some(len) = body_len {
            let Ok(length) = HeaderValue::from_str(&len.to_string()) else {
                return self.start_stream_fail("encode");
            };
            headers.insert(header::CONTENT_LENGTH, length);
            let Some(header) = encode_header(status, fresh, &headers) else {
                return self.start_stream_fail("encode");
            };
            let Ok(header_len) = u64::try_from(header.len()) else {
                return self.start_stream_fail("encode");
            };
            let Some(total_size) = header_len.checked_add(len) else {
                return self.start_stream_fail("limit");
            };
            let fits = if zone.max_size.is_some() {
                total_size <= cap
            } else {
                len <= cap
            };
            if !fits {
                return self.start_stream_fail("limit");
            }
            (header, total_size, None)
        } else {
            const PLACEHOLDER: &str = "00000000000000000000";
            let placeholder = HeaderValue::from_static(PLACEHOLDER);
            headers.insert(header::CONTENT_LENGTH, placeholder);
            let Some(header) = encode_header(status, fresh, &headers) else {
                return self.start_stream_fail("encode");
            };
            let Some(offset) = content_length_value_offset(&header) else {
                return self.start_stream_fail("encode");
            };
            let Ok(header_len) = u64::try_from(header.len()) else {
                return self.start_stream_fail("encode");
            };
            if header_len > cap {
                return self.start_stream_fail("limit");
            }
            (header, header_len, Some(offset))
        };
        let hash = cache_hash(&key);
        let Some(path) = zone.file_path(&hash) else {
            return self.start_stream_fail("encode");
        };
        let Some(parent) = path.parent() else {
            return self.start_stream_fail("encode");
        };
        let serial = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
        if !tmp.starts_with(&zone.path) {
            return self.start_stream_fail("encode");
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            return self.start_stream_fail("no_runtime");
        };
        self.plan = None;
        let store_trace = self.store_trace.take();
        let trace_context = store_trace.as_ref().and_then(StoreTrace::context);
        let (sender, receiver) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
        let finalize = Arc::new(AtomicBool::new(false));
        let handle = runtime.spawn(with_optional_context(
            trace_context,
            run_stream_store_traced(
                StreamSetup {
                    zone: Arc::clone(&zone),
                    path,
                    tmp,
                    header,
                    total_size,
                    expected: body_len,
                    content_length_offset,
                    ttl_ms: extra,
                },
                receiver,
                Arc::clone(&finalize),
                store_trace,
            ),
        ));
        self.stream = Some(StreamStore {
            sender: Some(sender),
            handle: Some(handle),
            finalize,
            pending: None,
            expected: body_len,
            sent: 0,
        });
        true
    }

    fn commit(&mut self) {
        if self.done {
            return;
        }
        let filled = self.need.is_some_and(|need| self.buf.len() as u64 == need);
        if self.need.is_some_and(|need| self.buf.len() as u64 > need) {
            self.done = true;
            self.plan = None;
            self.buf.clear();
            let seen = self.seen;
            self.finish_store("error", Some("limit"), Some(seen), false);
            return;
        }
        if !self.ended && !filled {
            return;
        }
        if self.need.is_some() && !filled {
            self.done = true;
            self.plan = None;
            let seen = self.seen;
            self.finish_store("error", Some("upstream_reset"), Some(seen), false);
            return;
        }
        let Some(plan) = self.plan.take() else {
            self.done = true;
            let seen = self.seen;
            self.finish_store("aborted", None, Some(seen), false);
            return;
        };
        self.done = true;
        let mut headers = plan.headers;
        headers.remove(header::TRANSFER_ENCODING);
        if let Ok(value) = HeaderValue::from_str(&self.buf.len().to_string()) {
            headers.insert(header::CONTENT_LENGTH, value);
        }
        let extra = u64::try_from(plan.ttl.as_millis()).unwrap_or(u64::MAX);
        let fresh = now_ms().saturating_add(extra);
        if let Some(bytes) = encode_entry(plan.status, fresh, &headers, &self.buf) {
            let bytes = Bytes::from(bytes);
            let zone = plan.zone;
            let key = plan.key;
            let body_len = self.buf.len() as u64;
            // Запись идёт отдельной задачей через tokio::fs. Заголовок тела,
            // который её запустил, не отдаётся до завершения записи, поэтому
            // следующий запрос после полностью прочитанного ответа уже видит
            // cache hit, как и при прежнем синхронном store.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let store_trace = self.store_trace.take();
                let trace_context = store_trace.as_ref().and_then(StoreTrace::context);
                self.write = Some(runtime.spawn(with_optional_context(
                    trace_context,
                    async move {
                        let result = zone.store_encoded_result(&key, bytes).await;
                        if let Some(store_trace) = store_trace {
                            match result {
                                Ok(()) => {
                                    store_trace.finish("complete", None, Some(body_len), false);
                                }
                                Err(kind) => {
                                    store_trace.finish("error", Some(kind), Some(body_len), false);
                                }
                            }
                        }
                    },
                )));
            } else {
                self.finish_store("error", Some("no_runtime"), Some(body_len), false);
            }
        } else {
            let body_len = self.buf.len() as u64;
            self.finish_store("error", Some("encode"), Some(body_len), false);
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(handle) = self.write.as_mut() else {
            return Poll::Ready(());
        };
        if Pin::new(handle).poll(cx).is_pending() {
            return Poll::Pending;
        }
        self.write = None;
        Poll::Ready(())
    }
}

impl Drop for StoreBody {
    fn drop(&mut self) {
        self.commit();
        let seen = self.seen;
        self.finish_store("aborted", None, Some(seen), false);
    }
}

impl Body for StoreBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if let Some(frame) = this.held.take() {
                if this.poll_write(cx).is_pending() {
                    this.held = Some(frame);
                    return Poll::Pending;
                }
                return Poll::Ready(Some(Ok(frame)));
            }
            let mut stream_result: Option<Result<Frame<Bytes>, Frame<Bytes>>> = None;
            let mut finalize_frame: Option<Frame<Bytes>> = None;
            if let Some(stream) = this.stream.as_mut() {
                if let Some(pending) = stream.pending.as_mut() {
                    match pending.wait.as_mut().poll(cx) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Ok(permit)) => {
                            let pending = stream.pending.take().expect("pending checked");
                            let len = pending.bytes.len() as u64;
                            permit.send(pending.bytes);
                            stream.sent = stream.sent.saturating_add(len);
                            if stream
                                .expected
                                .is_some_and(|expected| stream.sent >= expected)
                            {
                                finalize_frame = Some(pending.frame);
                            } else {
                                stream_result = Some(Ok(pending.frame));
                            }
                        }
                        Poll::Ready(Err(())) => {
                            let pending = stream.pending.take().expect("pending checked");
                            stream_result = Some(Err(pending.frame));
                        }
                    }
                }
            }
            if let Some(frame) = finalize_frame {
                if let Some(mut stream) = this.stream.take() {
                    this.write = stream.finish();
                }
                this.held = Some(frame);
                continue;
            }
            if let Some(result) = stream_result {
                match result {
                    Ok(frame) => return Poll::Ready(Some(Ok(frame))),
                    Err(frame) => {
                        // Писатель недоступен (ошибка диска/канала): прекращаем
                        // кэшировать, но ответ клиенту не ломаем.
                        this.stream = None;
                        return Poll::Ready(Some(Ok(frame)));
                    }
                }
            }
            if this.ended {
                if this.poll_write(cx).is_pending() {
                    return Poll::Pending;
                }
                return Poll::Ready(None);
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.ended = true;
                    if let Some(mut stream) = this.stream.take() {
                        if stream.expected.is_none()
                            || stream
                                .expected
                                .is_some_and(|expected| stream.sent >= expected)
                        {
                            this.write = stream.finish();
                        }
                    } else {
                        this.commit();
                    }
                    if this.poll_write(cx).is_pending() {
                        return Poll::Pending;
                    }
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Ok(frame))) => {
                    let data = frame.data_ref().cloned();
                    if let Some(data) = data {
                        this.seen = this.seen.saturating_add(data.len() as u64);
                        let stream_send = this
                            .stream
                            .as_ref()
                            .and_then(|stream| stream.sender.as_ref())
                            .map(reserve_stream_send);
                        if let Some(wait) = stream_send {
                            let stream = this.stream.as_mut().expect("sender checked");
                            stream.pending = Some(PendingStreamSend {
                                frame,
                                bytes: data,
                                wait,
                            });
                            continue;
                        }
                        if this.stream.is_some() {
                            this.stream = None;
                            return Poll::Ready(Some(Ok(frame)));
                        }
                        if let Some(plan) = &this.plan {
                            let cap = plan.zone.max_size.unwrap_or(8 * 1024 * 1024);
                            if this.buf.len() as u64 + data.len() as u64 > cap {
                                this.plan = None;
                                this.buf.clear();
                                let seen = this.seen;
                                this.finish_store("error", Some("limit"), Some(seen), false);
                            } else {
                                this.buf.extend_from_slice(&data);
                            }
                        }
                        this.commit();
                        if this.poll_write(cx).is_pending() {
                            this.held = Some(frame);
                            return Poll::Pending;
                        }
                    }
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(err))) => {
                    this.stream = None;
                    this.plan = None;
                    this.buf.clear();
                    this.done = true;
                    let seen = this.seen;
                    this.finish_store("aborted", None, Some(seen), false);
                    return Poll::Ready(Some(Err(err)));
                }
            }
        }
    }
}

async fn finish_slice(
    delivered: Delivered,
    proxy: &Proxy,
    ctx: &Ctx,
    path: String,
    client_headers: HeaderMap,
    last_attempt: u64,
) -> Response<RespBody> {
    if delivered.response.status() != StatusCode::PARTIAL_CONTENT {
        return finish_response(delivered, proxy, None, &Method::GET, ctx).await;
    }
    let span = content_span(delivered.response.headers());
    let Some((start, end, total)) = span else {
        return finish_response(delivered, proxy, None, &Method::GET, ctx).await;
    };
    if start != 0 {
        return finish_response(delivered, proxy, None, &Method::GET, ctx).await;
    }
    let addr = delivered.addr;
    let headers = rewrite_slice_headers(
        strip_response(delivered.response.headers(), &proxy.hide, false),
        total,
    );
    let body = take_body(delivered, proxy);
    let next = end.saturating_add(1);
    let response_body = if next >= total {
        body.boxed()
    } else {
        SliceBody {
            current: body,
            cont: Some(SliceCont {
                headers: client_headers,
                proxy: proxy.clone(),
                ctx: ctx.clone(),
                path,
                addr,
                slice: ctx.slice,
                next,
                total,
                next_attempt: last_attempt.saturating_add(1),
            }),
            pending: None,
        }
        .boxed()
    };
    let mut out = Response::new(response_body);
    *out.status_mut() = StatusCode::OK;
    *out.headers_mut() = headers;
    out
}

fn rewrite_slice_headers(mut headers: HeaderMap, total: u64) -> HeaderMap {
    headers.remove(header::CONTENT_RANGE);
    headers.remove(header::CONTENT_LENGTH);
    if let Ok(value) = HeaderValue::from_str(&total.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    headers
}

fn content_span(headers: &HeaderMap) -> Option<(u64, u64, u64)> {
    let text = headers.get(header::CONTENT_RANGE)?.to_str().ok()?.trim();
    let rest = text.strip_prefix("bytes ")?;
    let (span, total) = rest.split_once('/')?;
    if total == "*" {
        return None;
    }
    let (start, end) = span.split_once('-')?;
    let start = start.parse().ok()?;
    let end = end.parse().ok()?;
    let total = total.parse().ok()?;
    if end < start || total == 0 || end >= total {
        return None;
    }
    Some((start, end, total))
}

fn take_body(delivered: Delivered, proxy: &Proxy) -> UpstreamBody {
    let Delivered {
        response,
        sender,
        group,
        addr,
        guard,
        mut closer,
        trace,
    } = delivered;
    let left = content_length(response.headers()).ok().flatten();
    let recycle = match group {
        Some(group) if can_reuse(&response, proxy, &group) => {
            if let Some(shut) = closer.as_mut() {
                shut.armed = false;
            }
            Some(Recycle {
                sender: Some(sender),
                group,
                key: proxy.pool_key(addr),
            })
        }
        _ => {
            drop(sender);
            None
        }
    };
    UpstreamBody {
        inner: response.into_body(),
        timeout: proxy.read_timeout,
        sleep: None,
        left,
        recycle,
        guard,
        closer,
        trace,
    }
}

#[derive(Clone)]
struct SliceCont {
    headers: HeaderMap,
    proxy: Proxy,
    ctx: Ctx,
    path: String,
    addr: SocketAddr,
    slice: u64,
    next: u64,
    total: u64,
    next_attempt: u64,
}

type SliceFetch = Pin<Box<dyn Future<Output = io::Result<(UpstreamBody, u64, u64)>> + Send + Sync>>;

struct SliceBody {
    current: UpstreamBody,
    cont: Option<SliceCont>,
    pending: Option<SliceFetch>,
}

impl Body for SliceBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if this.pending.is_some() {
                let pending = this.pending.as_mut().unwrap();
                match pending.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        this.pending = None;
                        this.cont = None;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Ok((body, next, next_attempt))) => {
                        this.pending = None;
                        this.current = body;
                        if let Some(cont) = this.cont.as_mut() {
                            cont.next = next;
                            cont.next_attempt = next_attempt;
                        }
                    }
                }
            }
            match Pin::new(&mut this.current).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(item)) => return Poll::Ready(Some(item)),
                Poll::Ready(None) => {
                    let Some(cont) = this.cont.clone() else {
                        return Poll::Ready(None);
                    };
                    if cont.next >= cont.total || cont.slice == 0 {
                        this.cont = None;
                        return Poll::Ready(None);
                    }
                    this.pending = Some(Box::pin(pull_range(cont)));
                }
            }
        }
    }
}

async fn pull_range(cont: SliceCont) -> io::Result<(UpstreamBody, u64, u64)> {
    let end = cont
        .next
        .saturating_add(cont.slice)
        .saturating_sub(1)
        .min(cont.total.saturating_sub(1));
    let mut headers = cont.headers.clone();
    let value = HeaderValue::from_str(&format!("bytes={}-{end}", cont.next))
        .map_err(|_| io::Error::other("срез"))?;
    headers.insert(header::RANGE, value);
    let choice = Choice::Single(cont.addr);
    let mut carry = None;
    match send_once(
        Once {
            method: &Method::GET,
            headers: &headers,
            path: &cont.path,
            choice: &choice,
            attempt: cont.next_attempt,
        },
        &mut carry,
        None,
        &cont.proxy,
        &cont.ctx,
    )
    .await
    {
        Attempt::Response(delivered) => {
            let delivered = *delivered;
            let status = delivered.response.status();
            if status != StatusCode::PARTIAL_CONTENT && status != StatusCode::OK {
                return Err(io::Error::other("срез"));
            }
            let next = if status == StatusCode::OK {
                cont.total
            } else {
                end.saturating_add(1)
            };
            Ok((
                take_body(delivered, &cont.proxy),
                next,
                cont.next_attempt.saturating_add(1),
            ))
        }
        Attempt::ConnectTimeout | Attempt::SendTimeout => {
            Err(io::Error::new(ErrorKind::TimedOut, "таймаут"))
        }
        Attempt::Limit => Err(io::Error::other("тело больше лимита")),
        Attempt::ConnectReset | Attempt::SendReset => Err(io::Error::other("срез")),
    }
}

impl CacheZone {
    async fn ensure_index(&self) {
        self.ready.get_or_init(|| self.scan_index()).await;
    }

    async fn scan_index(&self) {
        let mut found: Vec<(PathBuf, u64, SystemTime)> = Vec::new();
        let mut stack = vec![self.path.clone()];
        while let Some(dir) = stack.pop() {
            let Ok(mut entries) = tokio::fs::read_dir(&dir).await else {
                continue;
            };
            loop {
                let Ok(Some(entry)) = entries.next_entry().await else {
                    break;
                };
                let file_type = match entry.file_type().await {
                    Ok(file_type) => file_type,
                    Err(_) => continue,
                };
                if file_type.is_dir() {
                    stack.push(entry.path());
                    continue;
                }
                if !entry.file_name().to_str().is_some_and(is_hash_name) {
                    continue;
                }
                let Ok(meta) = entry.metadata().await else {
                    continue;
                };
                let modified = meta.modified().unwrap_or(SystemTime::UNIX_EPOCH);
                found.push((entry.path(), meta.len(), modified));
            }
        }
        let mut state = lock(&self.state);
        state.entries.clear();
        state.total = 0;
        for (path, len, modified) in found {
            state.next_generation = state.next_generation.wrapping_add(1);
            let generation = state.next_generation;
            if state
                .entries
                .insert(
                    path,
                    CachedFile {
                        len,
                        modified,
                        generation,
                    },
                )
                .is_none()
            {
                state.total = state.total.saturating_add(len);
            }
        }
    }

    fn lookup_hot(&self, path: &Path, want_body: bool) -> Option<Found> {
        let mut state = lock(&self.state);
        if let Some(inactive) = self.inactive {
            let expired = state
                .hot
                .get(path)
                .is_some_and(|entry| entry.accessed.elapsed().unwrap_or_default() > inactive);
            if expired {
                if let Some(old) = state.hot.remove(path) {
                    state.hot_bytes = state.hot_bytes.saturating_sub(old.body_len);
                    state.hot_expired = state.hot_expired.saturating_add(1);
                }
                return None;
            }
        }
        if !state.hot.contains_key(path) {
            return None;
        }
        let tick = state.tick.saturating_add(1);
        state.tick = tick;
        let (status, fresh_until, headers, body, body_len) = {
            let entry = state.hot.get_mut(path).expect("hot entry checked above");
            entry.last_used = tick;
            entry.accessed = SystemTime::now();
            let body = if want_body {
                entry.body.clone()
            } else {
                Bytes::new()
            };
            (
                entry.status,
                entry.fresh_until,
                entry.headers.clone(),
                body,
                entry.body_len,
            )
        };
        state.hot_hits = state.hot_hits.saturating_add(1);
        drop(state);
        Some(Found {
            fresh: now_ms() < fresh_until,
            status,
            headers,
            body: FoundBody::Bytes(body),
            body_len,
            source: FoundSource::Hot,
        })
    }

    async fn lookup(&self, key: &str, want_body: bool) -> Option<Found> {
        let started = Instant::now();
        let found = self.lookup_inner(key, want_body).await;
        crate::metrics::observe_duration(crate::metrics::HistogramKind::CacheLookup, started);
        found
    }

    async fn lookup_inner(&self, key: &str, want_body: bool) -> Option<Found> {
        let path = self.file_path(&cache_hash(key))?;
        if let Some(found) = self.lookup_hot(&path, want_body) {
            self.log_stats("hot_hit");
            return Some(found);
        }
        self.ensure_index().await;
        let observed = self.entry_generation(&path);
        let file = match tokio::fs::File::open(&path).await {
            Ok(file) => file,
            Err(_) => {
                self.forget_if(&path, observed);
                return None;
            }
        };
        let meta = match file.metadata().await {
            Ok(meta) => meta,
            Err(_) => {
                self.forget_if(&path, observed);
                return None;
            }
        };
        if let Some(inactive) = self.inactive {
            let age = meta.modified().ok()?.elapsed().unwrap_or_default();
            if age > inactive {
                self.discard_entry(&path, observed).await;
                return None;
            }
        }
        let file_len = meta.len();
        let mut reader = BufReader::new(file);
        let Some(header) = read_entry_header(&mut reader).await else {
            self.discard_entry(&path, observed).await;
            return None;
        };
        let EntryHeader {
            status,
            fresh_until,
            mut headers,
            body_offset,
        } = header;
        let Some(body_len) = file_len.checked_sub(body_offset) else {
            self.discard_entry(&path, observed).await;
            return None;
        };
        let Some(declared) = declared_content_length(&headers) else {
            self.discard_entry(&path, observed).await;
            return None;
        };
        if declared.is_some_and(|len| len != body_len) {
            self.discard_entry(&path, observed).await;
            return None;
        }
        if declared.is_some() {
            if let Ok(value) = HeaderValue::from_str(&body_len.to_string()) {
                headers.insert(header::CONTENT_LENGTH, value);
            }
        }
        let warm = want_body && body_len <= self.hot_entry_limit();
        let body = if !want_body {
            drop(reader);
            FoundBody::Bytes(Bytes::new())
        } else if warm || body_len <= CACHE_STREAM_THRESHOLD {
            let Ok(len) = usize::try_from(body_len) else {
                self.discard_entry(&path, observed).await;
                return None;
            };
            let mut bytes = vec![0u8; len];
            if reader.read_exact(&mut bytes).await.is_err() {
                self.discard_entry(&path, observed).await;
                return None;
            }
            FoundBody::Bytes(Bytes::from(bytes))
        } else {
            FoundBody::File(reader)
        };
        let hot_seed = if warm {
            match &body {
                FoundBody::Bytes(bytes) => {
                    Some((status, fresh_until, headers.clone(), bytes.clone()))
                }
                FoundBody::File(_) => None,
            }
        } else {
            None
        };
        let modified = if touch(&path).await.is_ok() {
            SystemTime::now()
        } else {
            meta.modified().unwrap_or(SystemTime::UNIX_EPOCH)
        };
        self.note_disk_hit(&path, observed, modified, hot_seed);
        self.log_stats("disk_hit");
        Some(Found {
            fresh: now_ms() < fresh_until,
            status,
            headers,
            body,
            body_len,
            source: FoundSource::Disk,
        })
    }

    async fn discard_entry(&self, path: &Path, observed: Option<u64>) {
        if self.forget_if(path, observed) {
            let _ = tokio::fs::remove_file(path).await;
        }
    }

    #[allow(dead_code)]
    async fn store_encoded(self: &Arc<Self>, key: &str, entry: Bytes) {
        let _ = self.store_encoded_result(key, entry).await;
    }

    async fn store_encoded_result(
        self: &Arc<Self>,
        key: &str,
        entry: Bytes,
    ) -> Result<(), &'static str> {
        let started = Instant::now();
        let result = self.store_encoded_inner(key, entry).await;
        crate::metrics::observe_duration(crate::metrics::HistogramKind::CacheStore, started);
        result
    }

    async fn store_encoded_inner(
        self: &Arc<Self>,
        key: &str,
        entry: Bytes,
    ) -> Result<(), &'static str> {
        let size = entry.len() as u64;
        if size == 0 || self.max_size.is_some_and(|max| size > max) {
            return Err("limit");
        }
        let hash = cache_hash(key);
        let Some(path) = self.file_path(&hash) else {
            return Err("encode");
        };
        // Метаданные и срез тела для hot-слоя берём из тех же Bytes, что
        // пишем на диск; тело не копируется. Кладём в RAM только после
        // успешного rename+commit ниже.
        let hot_seed = {
            let mut slice: &[u8] = entry.as_ref();
            if let Some(header) = read_entry_header(&mut slice).await {
                match usize::try_from(header.body_offset) {
                    Ok(offset) if offset <= entry.len() => {
                        let body_len = (entry.len() - offset) as u64;
                        let valid = match declared_content_length(&header.headers) {
                            Some(None) => true,
                            Some(Some(len)) => len == body_len,
                            None => false,
                        };
                        if valid {
                            Some((header.status, header.fresh_until, header.headers, offset))
                        } else {
                            None
                        }
                    }
                    _ => None,
                }
            } else {
                None
            }
        };
        self.ensure_index().await;
        let mut ticket = self.reserve_store(&path, size);
        for victim in ticket.take_victims() {
            let _ = tokio::fs::remove_file(&victim).await;
        }
        let Some(parent) = path.parent() else {
            return Err("encode");
        };
        if tokio::fs::create_dir_all(parent).await.is_err() {
            return Err("io");
        }
        // Уникальный временный файл: два одновременных store одного ключа не
        // должны писать в один и тот же tmp и портить друг другу запись.
        let serial = NEXT_TMP.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
        if !tmp.starts_with(&self.path) {
            return Err("encode");
        }
        if tokio::fs::write(&tmp, entry.as_ref()).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err("io");
        }
        if rename_over(&tmp, &path).await.is_err() {
            let _ = tokio::fs::remove_file(&tmp).await;
            return Err("io");
        }
        let cleanup = ticket.commit(SystemTime::now());
        if let Some((status, fresh_until, headers, body_offset)) = hot_seed {
            let body = entry.slice(body_offset..);
            let mut state = lock(&self.state);
            state.insert_hot(
                self.declared,
                path.clone(),
                status,
                fresh_until,
                headers,
                body,
            );
        } else {
            // Успешный store всегда заменяет старую hot-запись; если entry
            // не разобрался для hot, старую RAM-копию всё равно убираем.
            let mut state = lock(&self.state);
            state.remove_hot(&path);
        }
        for victim in cleanup {
            let _ = tokio::fs::remove_file(&victim).await;
        }
        self.log_stats("store");
        Ok(())
    }

    #[cfg(test)]
    async fn store(self: &Arc<Self>, key: &str, bytes: &[u8]) {
        self.store_encoded(key, Bytes::copy_from_slice(bytes)).await;
    }

    /// Резервирует место в учёте до записи на диск. Возвращает билет, который
    /// освобождает резерв при отмене/ошибке и обновляет индекс после rename.
    fn reserve_store(self: &Arc<Self>, dest: &Path, size: u64) -> StoreTicket {
        let mut state = lock(&self.state);
        let mut victims = Vec::new();
        if let Some(inactive) = self.inactive {
            let now = SystemTime::now();
            let expired: Vec<PathBuf> = state
                .entries
                .iter()
                .filter(|(path, file)| {
                    path.as_path() != dest
                        && now.duration_since(file.modified).unwrap_or_default() > inactive
                })
                .map(|(path, _)| path.clone())
                .collect();
            for path in expired {
                if let Some(old) = state.entries.remove(&path) {
                    state.total = state.total.saturating_sub(old.len);
                    victims.push(path);
                }
            }
        }
        if let Some(old) = state.entries.remove(dest) {
            state.total = state.total.saturating_sub(old.len);
            victims.push(dest.to_path_buf());
        }
        if let Some(max) = self.max_size {
            while state
                .total
                .saturating_add(state.pending)
                .saturating_add(size)
                > max
            {
                let Some((path, len)) = state
                    .entries
                    .iter()
                    .min_by_key(|(_, file)| file.modified)
                    .map(|(path, file)| (path.clone(), file.len))
                else {
                    break;
                };
                state.entries.remove(&path);
                state.total = state.total.saturating_sub(len);
                victims.push(path);
            }
        }
        state.pending = state.pending.saturating_add(size);
        StoreTicket {
            zone: Arc::clone(self),
            path: dest.to_path_buf(),
            size,
            active: true,
            victims,
        }
    }

    fn entry_generation(&self, path: &Path) -> Option<u64> {
        lock(&self.state)
            .entries
            .get(path)
            .map(|file| file.generation)
    }

    /// Снимает запись индекса, только если её не успел заменить параллельный
    /// store/lookup. Возвращает true, только если отслеживаемая запись
    /// действительно снята: только тогда вызывающий может удалить файл.
    fn forget_if(&self, path: &Path, observed: Option<u64>) -> bool {
        let mut state = lock(&self.state);
        if state.entries.get(path).map(|file| file.generation) != observed {
            return false;
        }
        if let Some(old) = state.entries.remove(path) {
            state.total = state.total.saturating_sub(old.len);
            true
        } else {
            false
        }
    }

    fn note_disk_hit(
        &self,
        path: &Path,
        observed: Option<u64>,
        modified: SystemTime,
        hot: Option<(u16, u64, HeaderMap, Bytes)>,
    ) {
        let mut state = lock(&self.state);
        state.disk_hits = state.disk_hits.saturating_add(1);
        if state.entries.get(path).map(|file| file.generation) != observed {
            return;
        }
        let next = state.next_generation.wrapping_add(1);
        let updated = if let Some(file) = state.entries.get_mut(path) {
            file.modified = modified;
            file.generation = next;
            true
        } else {
            false
        };
        if updated {
            state.next_generation = next;
            if let Some((status, fresh_until, headers, body)) = hot {
                state.insert_hot(
                    self.declared,
                    path.to_path_buf(),
                    status,
                    fresh_until,
                    headers,
                    body,
                );
            }
        }
    }

    fn file_path(&self, hash: &str) -> Option<PathBuf> {
        if hash.len() != 64 || !hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        let hash = hash.to_ascii_lowercase();
        let mut cursor = hash.len();
        let mut path = self.path.clone();
        for level in &self.levels {
            let width = usize::from(*level);
            if cursor < width {
                return None;
            }
            cursor -= width;
            path.push(&hash[cursor..cursor + width]);
        }
        path.push(&hash);
        if path.starts_with(&self.path) {
            Some(path)
        } else {
            None
        }
    }
}

struct StoreTicket {
    zone: Arc<CacheZone>,
    path: PathBuf,
    size: u64,
    active: bool,
    victims: Vec<PathBuf>,
}

impl StoreTicket {
    fn take_victims(&mut self) -> Vec<PathBuf> {
        std::mem::take(&mut self.victims)
    }

    /// Увеличивает резерв на `add` байт для потоковой записи неизвестной длины.
    /// Возвращает файлы-жертвы, которые нужно удалить после освобождения lock.
    fn try_grow(&mut self, add: u64) -> Option<Vec<PathBuf>> {
        if add == 0 {
            return Some(Vec::new());
        }
        let mut state = lock(&self.zone.state);
        let new_size = self.size.checked_add(add)?;
        let mut victims = Vec::new();
        if let Some(max) = self.zone.max_size {
            if new_size > max {
                return None;
            }
            let need = state
                .total
                .saturating_add(state.pending)
                .saturating_add(add);
            if need > max {
                let evictable: u64 = state
                    .entries
                    .iter()
                    .filter(|(path, _)| path.as_path() != self.path.as_path())
                    .map(|(_, file)| file.len)
                    .sum();
                if need.saturating_sub(evictable) > max {
                    return None;
                }
            }
            while state
                .total
                .saturating_add(state.pending)
                .saturating_add(add)
                > max
            {
                let Some((path, len)) = state
                    .entries
                    .iter()
                    .filter(|(path, _)| path.as_path() != self.path.as_path())
                    .min_by_key(|(_, file)| file.modified)
                    .map(|(path, file)| (path.clone(), file.len))
                else {
                    break;
                };
                state.entries.remove(&path);
                state.total = state.total.saturating_sub(len);
                victims.push(path);
            }
        }
        state.pending = state.pending.saturating_add(add);
        self.size = new_size;
        Some(victims)
    }

    fn commit(mut self, modified: SystemTime) -> Vec<PathBuf> {
        let mut state = lock(&self.zone.state);
        state.pending = state.pending.saturating_sub(self.size);
        state.next_generation = state.next_generation.wrapping_add(1);
        let generation = state.next_generation;
        if let Some(old) = state.entries.insert(
            self.path.clone(),
            CachedFile {
                len: self.size,
                modified,
                generation,
            },
        ) {
            state.total = state.total.saturating_sub(old.len);
        }
        state.total = state.total.saturating_add(self.size);
        let mut cleanup = Vec::new();
        if let Some(max) = self.zone.max_size {
            // Пока другие store ещё пишут (pending), сумма может превышать
            // max; каждый commit подчищает уже записанные файлы, поэтому
            // после завершения всех записей сумма снова не больше max.
            // Только что записанный self.path жертвой не выбирается: его
            // удаление могло бы гоняться с параллельным store того же ключа.
            while state.total.saturating_add(state.pending) > max {
                let Some((path, len)) = state
                    .entries
                    .iter()
                    .filter(|(path, _)| path.as_path() != self.path.as_path())
                    .min_by_key(|(_, file)| file.modified)
                    .map(|(path, file)| (path.clone(), file.len))
                else {
                    break;
                };
                state.entries.remove(&path);
                state.total = state.total.saturating_sub(len);
                cleanup.push(path);
            }
        }
        self.active = false;
        cleanup
    }
}

impl Drop for StoreTicket {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut state = lock(&self.zone.state);
        state.pending = state.pending.saturating_sub(self.size);
    }
}

static NEXT_TMP: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn is_hash_name(name: &str) -> bool {
    name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn cache_hash(key: &str) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, key.as_bytes());
    let mut out = String::with_capacity(digest.as_ref().len() * 2);
    for byte in digest.as_ref() {
        out.push_str(&format!("{byte:02x}"));
    }
    out
}

async fn rename_over(from: &Path, to: &Path) -> io::Result<()> {
    match tokio::fs::rename(from, to).await {
        Ok(()) => Ok(()),
        Err(_) if cfg!(windows) => {
            let _ = tokio::fs::remove_file(to).await;
            tokio::fs::rename(from, to).await
        }
        Err(err) => Err(err),
    }
}

async fn touch(path: &Path) -> io::Result<()> {
    let file = tokio::fs::OpenOptions::new().write(true).open(path).await?;
    file.set_modified(SystemTime::now()).await
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn encode_header(status: u16, fresh_until: u64, headers: &HeaderMap) -> Option<Vec<u8>> {
    if headers.len() > usize::from(u16::MAX) {
        return None;
    }
    let mut buf = Vec::new();
    buf.extend_from_slice(b"NGC1");
    buf.extend_from_slice(&status.to_le_bytes());
    buf.extend_from_slice(&fresh_until.to_le_bytes());
    buf.extend_from_slice(&(headers.len() as u16).to_le_bytes());
    for (name, value) in headers.iter() {
        let name = name.as_str().as_bytes();
        let value = value.as_bytes();
        if name.len() > usize::from(u16::MAX) || value.len() > usize::from(u16::MAX) {
            return None;
        }
        buf.extend_from_slice(&(name.len() as u16).to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(&(value.len() as u16).to_le_bytes());
        buf.extend_from_slice(value);
    }
    Some(buf)
}

fn encode_entry(
    status: u16,
    fresh_until: u64,
    headers: &HeaderMap,
    body: &[u8],
) -> Option<Vec<u8>> {
    let mut buf = encode_header(status, fresh_until, headers)?;
    buf.extend_from_slice(body);
    Some(buf)
}

fn content_length_value_offset(header: &[u8]) -> Option<usize> {
    if header.len() < 16 || &header[..4] != b"NGC1" {
        return None;
    }
    let count = usize::from(u16::from_le_bytes(header[14..16].try_into().ok()?));
    let mut pos = 16;
    for _ in 0..count {
        if header.len() - pos < 2 {
            return None;
        }
        let name_len = usize::from(u16::from_le_bytes(header[pos..pos + 2].try_into().ok()?));
        pos += 2;
        if header.len() - pos < name_len + 2 {
            return None;
        }
        let name = &header[pos..pos + name_len];
        pos += name_len;
        let value_len = usize::from(u16::from_le_bytes(header[pos..pos + 2].try_into().ok()?));
        pos += 2;
        if header.len() - pos < value_len {
            return None;
        }
        if name.eq_ignore_ascii_case(b"content-length") {
            return Some(pos);
        }
        pos += value_len;
    }
    None
}

struct EntryHeader {
    status: u16,
    fresh_until: u64,
    headers: HeaderMap,
    body_offset: u64,
}

/// Читает только заголовочную часть cache-entry из уже открытого файла.
/// Тело остаётся в reader и для больших записей отдаётся потоком.
async fn read_entry_header<R: AsyncRead + Unpin>(reader: &mut R) -> Option<EntryHeader> {
    let mut offset = 0u64;
    let mut head = [0u8; 16];
    reader.read_exact(&mut head).await.ok()?;
    offset = offset.checked_add(16)?;
    if &head[..4] != b"NGC1" {
        return None;
    }
    let status = u16::from_le_bytes(head[4..6].try_into().ok()?);
    let fresh_until = u64::from_le_bytes(head[6..14].try_into().ok()?);
    let count = usize::from(u16::from_le_bytes(head[14..16].try_into().ok()?));
    let mut headers = HeaderMap::new();
    let mut short = [0u8; 2];
    for _ in 0..count {
        reader.read_exact(&mut short).await.ok()?;
        offset = offset.checked_add(2)?;
        let name_len = usize::from(u16::from_le_bytes(short));
        let mut name = vec![0u8; name_len];
        reader.read_exact(&mut name).await.ok()?;
        offset = offset.checked_add(name_len as u64)?;
        reader.read_exact(&mut short).await.ok()?;
        offset = offset.checked_add(2)?;
        let value_len = usize::from(u16::from_le_bytes(short));
        let mut value = vec![0u8; value_len];
        reader.read_exact(&mut value).await.ok()?;
        offset = offset.checked_add(value_len as u64)?;
        let name = HeaderName::from_bytes(&name).ok()?;
        let value = HeaderValue::from_bytes(&value).ok()?;
        headers.append(name, value);
    }
    Some(EntryHeader {
        status,
        fresh_until,
        headers,
        body_offset: offset,
    })
}

/// `None` — заголовок Content-Length некорректен или противоречив; иначе
/// `Some(None)` — его нет, `Some(Some(len))` — заявленная длина тела.
fn declared_content_length(headers: &HeaderMap) -> Option<Option<u64>> {
    let mut declared = None;
    for value in headers.get_all(header::CONTENT_LENGTH).iter() {
        let len = value.to_str().ok()?.trim().parse::<u64>().ok()?;
        if declared.is_some_and(|old| old != len) {
            return None;
        }
        declared = Some(len);
    }
    Some(declared)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    use super::*;

    struct Mock {
        addr: SocketAddr,
        hits: Arc<Mutex<Vec<String>>>,
        accepts: Arc<AtomicU32>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Mock {
        async fn serve(response: &'static [u8], keep: bool) -> Self {
            Self::run(move |mut socket, hits| {
                let response = response.to_vec();
                async move {
                    loop {
                        let Some((head, body)) = read_message(&mut socket).await else {
                            break;
                        };
                        let text = format!("{head}\n{}", String::from_utf8_lossy(&body));
                        hits.lock().unwrap_or_else(|err| err.into_inner()).push(text);
                        if head.to_ascii_lowercase().contains("upgrade:") {
                            let _ = socket
                                .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                                .await;
                            let mut ping = [0u8; 4];
                            if socket.read_exact(&mut ping).await.is_ok() {
                                let _ = socket.write_all(b"pong").await;
                            }
                            break;
                        }
                        if socket.write_all(&response).await.is_err() || !keep {
                            break;
                        }
                    }
                }
            })
            .await
        }

        async fn reset() -> Self {
            Self::run(|mut socket, hits| async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
            })
            .await
        }

        async fn hold(gate: Arc<tokio::sync::Notify>) -> Self {
            Self::run(move |mut socket, hits| {
                let gate = Arc::clone(&gate);
                async move {
                    if let Some((head, _)) = read_message(&mut socket).await {
                        hits.lock().unwrap_or_else(|err| err.into_inner()).push(head);
                    }
                    gate.notified().await;
                    let _ = socket
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nheld",
                        )
                        .await;
                }
            })
            .await
        }

        async fn stall() -> Self {
            Self::run(|_socket, _hits| async move {
                sleep(Duration::from_secs(30)).await;
            })
            .await
        }

        async fn later(delay: Duration) -> Self {
            Self::run(move |mut socket, hits| async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
                sleep(delay).await;
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                    )
                    .await;
            })
            .await
        }

        async fn run<F, Fut>(handle: F) -> Self
        where
            F: Fn(TcpStream, Arc<Mutex<Vec<String>>>) -> Fut + Send + Sync + 'static,
            Fut: std::future::Future<Output = ()> + Send + 'static,
        {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let hits = Arc::new(Mutex::new(Vec::new()));
            let accepts = Arc::new(AtomicU32::new(0));
            let shutdown = CancellationToken::new();
            let stop = shutdown.clone();
            let seen = Arc::clone(&hits);
            let opened = Arc::clone(&accepts);
            let task = tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        () = stop.cancelled() => break,
                        result = listener.accept() => result,
                    };
                    let Ok((socket, _)) = accepted else { break };
                    opened.fetch_add(1, Ordering::SeqCst);
                    let hits = Arc::clone(&seen);
                    tokio::spawn(handle(socket, hits));
                }
            });
            Self {
                addr,
                hits,
                accepts,
                shutdown,
                task,
            }
        }

        async fn stop(self) {
            self.shutdown.cancel();
            let _ = self.task.await;
        }
    }

    struct Running {
        addr: SocketAddr,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        async fn boot(text: &str) -> Self {
            Self::boot_watched(text).await.0
        }

        /// То же, что `boot`, но возвращает клон `Proxy` (его `Arc<ProxyStats>`
        /// разделён с сервером) и клон `Config` для снимка метрик.
        async fn boot_watched(text: &str) -> (Self, Proxy, crate::config::Config) {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("nginx.conf");
            std::fs::write(&path, text).unwrap();
            let config = crate::config::load(&path).unwrap();
            let proxy = config.sites[0].locations[0].proxy.clone().unwrap();
            let metrics_config = config.clone();
            let server = crate::server::Server::bind(config).await.unwrap();
            let addr = server.local_addr();
            let shutdown = CancellationToken::new();
            let token = shutdown.clone();
            let task = tokio::spawn(async move {
                server.serve(token).await.unwrap();
            });
            (
                Self {
                    addr,
                    shutdown,
                    task,
                },
                proxy,
                metrics_config,
            )
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    fn conf(http_extra: &str, location: &str) -> String {
        format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\n{http_extra}\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
    }

    async fn ask(addr: SocketAddr, request: &str) -> String {
        let mut socket = TcpStream::connect(addr).await.unwrap();
        socket.write_all(request.as_bytes()).await.unwrap();
        let buf = timeout(
            Duration::from_secs(5),
            crate::http::read_response(&mut socket),
        )
        .await
        .unwrap_or_else(|_| Ok(Vec::new()))
        .unwrap_or_default();
        String::from_utf8_lossy(&buf).into_owned()
    }

    async fn read_message(socket: &mut TcpStream) -> Option<(String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let end = loop {
            let n = socket.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 64 * 1024 {
                return None;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut body = buf[end + 4..].to_vec();
        let need = head
            .lines()
            .find_map(|line| {
                let rest = line
                    .strip_prefix("Content-Length:")
                    .or_else(|| line.strip_prefix("content-length:"))?;
                rest.trim().parse::<usize>().ok()
            })
            .unwrap_or(0);
        while body.len() < need {
            let n = socket.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(need);
        Some((head, body))
    }

    #[tokio::test]
    async fn upstream_break_is_bad_gateway() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let running =
            Running::boot(&conf("", &format!("proxy_pass http://127.0.0.1:{port};"))).await;
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(
            response.contains("502") || response.contains("504"),
            "{response}"
        );
        assert!(response.contains("шлюза"), "{response}");
        running.stop().await;
    }

    #[tokio::test]
    async fn upstream_without_keepalive_closes_after_the_response() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nprox";
        let mock = Mock::serve(response, true).await;
        let running = Running::boot(&conf(
            "",
            &format!("proxy_pass http://127.0.0.1:{};", mock.addr.port()),
        ))
        .await;
        let first = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(first.contains("prox"), "{first}");
        let second = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(second.contains("prox"), "{second}");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 2);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn proxies_request_and_strips_hop_headers() {
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close, X-Hop\r\nX-Hop: hidden\r\nKeep-Alive: timeout=5\r\nX-Show: visible\r\n\r\nok";
        let mock = Mock::serve(response, false).await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_set_header X-Real $remote_addr;\nproxy_pass http://{};",
                mock.addr
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET /api HTTP/1.1\r\nHost: t\r\nConnection: close, X-Drop\r\nX-Drop: secret\r\nKeep-Alive: timeout=9\r\nX-Keep: yes\r\n\r\n",
        )
        .await;
        let lower = body.to_ascii_lowercase();
        assert!(lower.contains("200"), "{body}");
        assert!(body.contains("ok"), "{body}");
        assert!(lower.contains("x-show"), "{body}");
        assert!(lower.contains("visible"), "{body}");
        assert!(!lower.contains("x-hop"), "{body}");
        assert!(!lower.contains("hidden"), "{body}");
        assert!(!lower.contains("timeout=5"), "{body}");
        let seen = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let head = seen
            .first()
            .expect("апстрим не видел запрос")
            .to_ascii_lowercase();
        assert!(head.contains("get /api"), "{head}");
        assert!(head.contains("x-keep"), "{head}");
        assert!(head.contains("x-real"), "{head}");
        assert!(head.contains("127.0.0.1"), "{head}");
        assert!(!head.contains("x-drop"), "{head}");
        assert!(!head.contains("secret"), "{head}");
        assert!(!head.contains("timeout=9"), "{head}");
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn oversized_body_is_not_sent_upstream() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nclient_max_body_size 4;\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let response = ask(
            running.addr,
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 100\r\n\r\n",
        )
        .await;
        assert!(response.contains("413"), "{response}");
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 0);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn get_retries_and_post_does_not() {
        let live = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed = listener.local_addr().unwrap();
        drop(listener);
        let upstream = format!("upstream u {{ server {closed}; server {}; }}", live.addr);
        let running = Running::boot(&conf(&upstream, "proxy_pass http://u;")).await;
        let post = ask(
            running.addr,
            "POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 0\r\n\r\n",
        )
        .await;
        assert!(post.contains("502") || post.contains("504"), "{post}");
        assert!(
            live.hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .is_empty(),
            "POST ушёл на второй сервер"
        );
        let get = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(get.contains("200"), "{get}");
        assert_eq!(
            live.hits
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .len(),
            1
        );
        running.stop().await;
        live.stop().await;
    }

    #[tokio::test]
    async fn weights_and_failure_pause() {
        let heavy = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nA",
            false,
        )
        .await;
        let light = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nConnection: close\r\n\r\nB",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {} weight=2; server {} weight=1; }}",
                heavy.addr, light.addr
            ),
            "proxy_pass http://u;",
        ))
        .await;
        for _ in 0..3 {
            let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
            assert!(response.contains("200"), "{response}");
        }
        assert_eq!(heavy.accepts.load(Ordering::SeqCst), 2);
        assert_eq!(light.accepts.load(Ordering::SeqCst), 1);
        running.stop().await;

        let bad = Mock::reset().await;
        let good = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            &format!(
                "upstream u {{ server {} max_fails=1 fail_timeout=60s; server {}; }}",
                bad.addr, good.addr
            ),
            "proxy_pass http://u;",
        ))
        .await;
        let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(first.contains("200"), "{first}");
        let second = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(second.contains("200"), "{second}");
        assert_eq!(
            bad.accepts.load(Ordering::SeqCst),
            1,
            "упавший сервер взят снова"
        );
        assert_eq!(good.accepts.load(Ordering::SeqCst), 2);
        running.stop().await;
        heavy.stop().await;
        light.stop().await;
        bad.stop().await;
        good.stop().await;
    }

    #[tokio::test]
    async fn keepalive_reuses_the_upstream_connection() {
        let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ))
        .await;
        for _ in 0..2 {
            let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
            assert!(response.contains("200"), "{response}");
            assert!(response.contains("ok"), "{response}");
        }
        assert_eq!(mock.accepts.load(Ordering::SeqCst), 1);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn websocket_bytes_pass_through() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_http_version 1.1;\nproxy_set_header Upgrade $http_upgrade;\nproxy_set_header Connection upgrade;\nproxy_pass http://{};",
                mock.addr
            ),
        ))
        .await;
        let mut socket = TcpStream::connect(running.addr).await.unwrap();
        socket
            .write_all(b"GET /chat HTTP/1.1\r\nHost: t\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let mut tmp = [0u8; 256];
        let end = timeout(Duration::from_secs(2), async {
            loop {
                let n = socket.read(&mut tmp).await.unwrap();
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
            }
        })
        .await;
        assert!(end.is_ok(), "{}", String::from_utf8_lossy(&buf));
        let text = String::from_utf8_lossy(&buf);
        assert!(text.contains("101"), "{text}");
        socket.write_all(b"ping").await.unwrap();
        let mut pong = [0u8; 4];
        timeout(Duration::from_secs(2), socket.read_exact(&mut pong))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&pong, b"pong");
        running.stop().await;
        mock.stop().await;
    }

    #[test]
    fn https_proxy_pass_loads_with_verify_on_and_variables_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(
            &path,
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { proxy_pass https://127.0.0.1:1; } } }\n",
        )
        .unwrap();
        let config = crate::config::load(&path).unwrap();
        let proxy = config.sites[0].locations[0].proxy.as_ref().unwrap();
        let tls = proxy.tls.as_ref().expect("https profile");
        assert!(tls.verify, "verify on by default");
        assert_eq!(tls.name_label, "127.0.0.1");
        assert!(!tls.config.enable_sni, "SNI off by default");
        assert_eq!(tls.config.alpn_protocols, vec![b"http/1.1".to_vec()]);
        std::fs::write(
            &path,
            "events { worker_connections 8; } http { server { listen 127.0.0.1:9; location / { proxy_pass http://$host; } } }\n",
        )
        .unwrap();
        let err = crate::config::load(&path).unwrap_err();
        assert!(err.to_string().contains("переменные"), "{err}");
    }

    const OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";

    fn upstream(method: &str, left: SocketAddr, right: SocketAddr) -> String {
        format!("upstream u {{\n{method}\nserver {left};\nserver {right};\n}}")
    }

    async fn repeat(addr: SocketAddr, times: usize) {
        for _ in 0..times {
            let response = ask(addr, "GET /stick HTTP/1.1\r\nHost: t\r\n\r\n").await;
            assert!(response.contains("200"), "{response}");
        }
    }

    #[tokio::test]
    async fn hash_stays_on_one_peer() {
        let left = Mock::serve(OK, false).await;
        let right = Mock::serve(OK, false).await;
        let running = Running::boot(&conf(
            &upstream("hash $request_uri consistent;", left.addr, right.addr),
            "proxy_pass http://u;",
        ))
        .await;
        repeat(running.addr, 8).await;
        let counts = [
            left.accepts.load(Ordering::SeqCst),
            right.accepts.load(Ordering::SeqCst),
        ];
        assert!(
            counts == [8, 0] || counts == [0, 8],
            "запросы к одному пути разошлись: {counts:?}"
        );
        running.stop().await;
        left.stop().await;
        right.stop().await;
    }

    #[tokio::test]
    async fn ip_hash_stays_on_one_peer() {
        let left = Mock::serve(OK, false).await;
        let right = Mock::serve(OK, false).await;
        let running = Running::boot(&conf(
            &upstream("ip_hash;", left.addr, right.addr),
            "proxy_pass http://u;",
        ))
        .await;
        repeat(running.addr, 6).await;
        let counts = [
            left.accepts.load(Ordering::SeqCst),
            right.accepts.load(Ordering::SeqCst),
        ];
        assert!(
            counts == [6, 0] || counts == [0, 6],
            "один клиент ушёл на оба сервера: {counts:?}"
        );
        running.stop().await;
        left.stop().await;
        right.stop().await;
    }

    #[test]
    fn ip_hash_uses_the_network_prefix() {
        let a = ip_hash("10.0.0.1".parse().unwrap());
        let same = ip_hash("10.0.0.9".parse().unwrap());
        let other = ip_hash("10.1.0.1".parse().unwrap());
        assert_eq!(a, same);
        assert_ne!(a, other);
    }

    #[tokio::test]
    async fn least_conn_skips_the_busy_peer() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let busy = Mock::hold(Arc::clone(&gate)).await;
        let free = Mock::serve(OK, false).await;
        let running = Running::boot(&conf(
            &upstream("least_conn;", busy.addr, free.addr),
            "proxy_pass http://u;",
        ))
        .await;
        let first = tokio::spawn(ask(running.addr, "GET /a HTTP/1.1\r\nHost: t\r\n\r\n"));
        for _ in 0..100 {
            if busy.accepts.load(Ordering::SeqCst) >= 1 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(busy.accepts.load(Ordering::SeqCst), 1);
        let second = ask(running.addr, "GET /b HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(second.contains("200"), "{second}");
        assert_eq!(free.accepts.load(Ordering::SeqCst), 1, "{second}");
        assert_eq!(busy.accepts.load(Ordering::SeqCst), 1);
        gate.notify_one();
        let first = first.await.unwrap();
        assert!(first.contains("held"), "{first}");
        running.stop().await;
        busy.stop().await;
        free.stop().await;
    }

    #[tokio::test]
    async fn random_reaches_both_peers() {
        let left = Mock::serve(OK, false).await;
        let right = Mock::serve(OK, false).await;
        let running = Running::boot(&conf(
            &upstream("random;", left.addr, right.addr),
            "proxy_pass http://u;",
        ))
        .await;
        repeat(running.addr, 40).await;
        assert!(left.accepts.load(Ordering::SeqCst) > 0);
        assert!(right.accepts.load(Ordering::SeqCst) > 0);
        running.stop().await;
        left.stop().await;
        right.stop().await;
    }

    #[tokio::test]
    async fn least_time_prefers_the_fast_peer() {
        let slow = Mock::later(Duration::from_millis(200)).await;
        let fast = Mock::serve(OK, false).await;
        let running = Running::boot(&conf(
            &upstream("least_time header;", slow.addr, fast.addr),
            "proxy_pass http://u;",
        ))
        .await;
        for _ in 0..5 {
            let response = ask(running.addr, "GET /t HTTP/1.1\r\nHost: t\r\n\r\n").await;
            assert!(response.contains("200"), "{response}");
        }
        assert_eq!(slow.accepts.load(Ordering::SeqCst), 1);
        assert!(fast.accepts.load(Ordering::SeqCst) > slow.accepts.load(Ordering::SeqCst));
        running.stop().await;
        slow.stop().await;
        fast.stop().await;
    }

    #[tokio::test]
    async fn sticky_cookie_returns_to_its_peer() {
        let left = Mock::serve(OK, false).await;
        let right = Mock::serve(OK, false).await;
        let block = format!(
            "upstream u {{\nserver {} route=a;\nserver {} route=b;\nsticky cookie node path=/ httponly;\n}}",
            left.addr, right.addr
        );
        let running = Running::boot(&conf(&block, "proxy_pass http://u;")).await;
        let first = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        let lower = first.to_ascii_lowercase();
        assert!(lower.contains("200"), "{first}");
        assert!(lower.contains("set-cookie:"), "{first}");
        assert!(lower.contains("node=a"), "{first}");
        assert!(lower.contains("httponly"), "{first}");
        assert!(lower.contains("path=/"), "{first}");
        assert_eq!(left.accepts.load(Ordering::SeqCst), 1);
        assert_eq!(right.accepts.load(Ordering::SeqCst), 0);
        let to_b = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nCookie: node=b\r\n\r\n",
        )
        .await;
        assert!(to_b.contains("200"), "{to_b}");
        assert_eq!(right.accepts.load(Ordering::SeqCst), 1);
        let to_a = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nCookie: node=a\r\n\r\n",
        )
        .await;
        assert!(to_a.contains("200"), "{to_a}");
        assert_eq!(left.accepts.load(Ordering::SeqCst), 2);
        running.stop().await;
        left.stop().await;
        right.stop().await;
    }

    #[test]
    fn rejects_unknown_balancer_and_a_second_method() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        let cases = [
            (
                "upstream u { server 127.0.0.1:1; hash $host; }",
                "ещё не принимается",
            ),
            (
                "upstream u { server 127.0.0.1:1; hash $uri; ip_hash; }",
                "один способ",
            ),
            (
                "upstream u { server 127.0.0.1:1; sticky learn name=x; }",
                "ещё не принимаются",
            ),
            (
                "upstream u { server 127.0.0.1:1; sticky route $route; }",
                "ещё не принимаются",
            ),
        ];
        for (extra, needle) in cases {
            let text = format!(
                "events {{ worker_connections 8; }} http {{ {extra} server {{ listen 127.0.0.1:9; location / {{ proxy_pass http://u; }} }} }}\n"
            );
            std::fs::write(&path, text).unwrap();
            let err = crate::config::load(&path).unwrap_err();
            assert!(err.to_string().contains(needle), "{extra} -> {err}");
        }
    }

    fn get_close(path: &str) -> String {
        format!("GET {path} HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
    }

    fn cache_root(name: &str) -> (tempfile::TempDir, String) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        let text = path.display().to_string().replace('\\', "/");
        (dir, text)
    }

    fn files_under(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
        let mut out = Vec::new();
        fn walk(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
            let Ok(entries) = std::fs::read_dir(dir) else {
                return;
            };
            for entry in entries.flatten() {
                let path = entry.path();
                if path.is_dir() {
                    walk(&path, out);
                } else {
                    out.push(path);
                }
            }
        }
        walk(dir, &mut out);
        out
    }

    fn assert_hash_files(cache: &std::path::Path) {
        let files = files_under(cache);
        assert!(!files.is_empty(), "кэш пуст");
        for path in files {
            let name = path
                .file_name()
                .and_then(|item| item.to_str())
                .unwrap_or("");
            assert!(
                name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "{name}"
            );
            assert!(path.starts_with(cache), "{}", path.display());
        }
    }

    #[tokio::test]
    async fn stage10_cache_hits_and_stays_inside_hash_files() {
        let (dir, cache) = cache_root("cache");
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody",
            false,
        )
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let first = ask(running.addr, &get_close("/item")).await;
        let second = ask(running.addr, &get_close("/item")).await;
        assert!(first.contains("200") && first.contains("body"), "{first}");
        assert!(second.contains("body"), "{second}");
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1);
        assert_hash_files(&dir.path().join("cache"));
        let outside = ask(running.addr, &get_close("/../../outside")).await;
        assert!(outside.contains("200"), "{outside}");
        let encoded = ask(running.addr, &get_close("/foo/%2e%2e/%2e%2e/secret")).await;
        assert!(encoded.contains("200"), "{encoded}");
        for path in files_under(dir.path()) {
            assert!(
                path.starts_with(dir.path().join("cache")),
                "файл вне кэша: {}",
                path.display()
            );
            let name = path
                .file_name()
                .and_then(|item| item.to_str())
                .unwrap_or("");
            assert!(
                name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()),
                "{name}"
            );
            assert!(!name.contains(".."), "{name}");
        }
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn stage10_max_size_drops_older_entry() {
        let (dir, cache) = cache_root("cache");
        let body = "x".repeat(2000);
        let response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: 2000\r\nConnection: close\r\n\r\n{body}");
        let bytes = response.into_bytes();
        let mock = Mock::run(move |mut socket, hits| {
            let bytes = bytes.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&bytes).await;
                }
            }
        })
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1 max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let _ = ask(running.addr, &get_close("/a")).await;
        let _ = ask(running.addr, &get_close("/b")).await;
        let files = files_under(&dir.path().join("cache"));
        let total: u64 = files
            .iter()
            .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
            .sum();
        assert!(total <= 3000, "кэш вырос до {total}");
        assert_hash_files(&dir.path().join("cache"));
        let _ = ask(running.addr, &get_close("/a")).await;
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 3, "старая запись должна была уйти");
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn stage10_mirror_does_not_wait() {
        let gate = Arc::new(tokio::sync::Notify::new());
        let main = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
            false,
        )
        .await;
        let mirror = Mock::hold(Arc::clone(&gate)).await;
        let third = Mock::stall().await;
        let closed = {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            drop(listener);
            port
        };
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nproxy_pass http://{};\n}}\nlocation /copy {{\nmirror /again;\nmirror_request_body on;\nproxy_pass http://{};\n}}\nlocation /again {{\nproxy_pass http://{};\n}}\nlocation /down {{\nproxy_pass http://127.0.0.1:{closed};\n}}\n}}\n}}\n",
            main.addr, mirror.addr, third.addr
        ))
        .await;
        let started = std::time::Instant::now();
        let response = ask(running.addr, &get_close("/page")).await;
        let elapsed = started.elapsed();
        assert!(
            response.contains("200") && response.contains("MAIN"),
            "{response}"
        );
        assert!(
            elapsed < Duration::from_millis(800),
            "клиент ждал зеркало: {elapsed:?}"
        );
        let saw = timeout(Duration::from_millis(800), async {
            loop {
                if !mirror
                    .hits
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .is_empty()
                {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(saw.is_ok(), "зеркало не получило запрос");
        assert!(
            third.accepts.load(Ordering::SeqCst) == 0,
            "зеркало зеркала выполнилось"
        );
        gate.notify_waiters();
        let down = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /down;\nproxy_pass http://{};\n}}\nlocation /down {{\nproxy_pass http://127.0.0.1:{closed};\n}}\n}}\n}}\n",
            main.addr
        ))
        .await;
        let started = std::time::Instant::now();
        let response = ask(down.addr, &get_close("/page")).await;
        assert!(response.contains("MAIN"), "{response}");
        assert!(started.elapsed() < Duration::from_millis(800));
        let stall = Mock::stall().await;
        let held = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /slow;\nproxy_pass http://{};\n}}\nlocation /slow {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, stall.addr
        ))
        .await;
        let started = std::time::Instant::now();
        let response = ask(held.addr, &get_close("/page")).await;
        assert!(
            response.contains("200") && response.contains("MAIN"),
            "{response}"
        );
        assert!(started.elapsed() < Duration::from_millis(800));
        let accepted = timeout(Duration::from_millis(800), async {
            loop {
                if stall.accepts.load(Ordering::SeqCst) >= 1 {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(accepted.is_ok(), "молчащее зеркало не приняло соединение");
        running.stop().await;
        down.stop().await;
        held.stop().await;
        main.stop().await;
        mirror.stop().await;
        third.stop().await;
        stall.stop().await;
    }

    #[tokio::test]
    async fn stage10_mirror_can_drop_the_body() {
        let main = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nMAIN",
            false,
        )
        .await;
        let mirror = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nmirror /copy;\nmirror_request_body off;\nproxy_pass http://{};\n}}\nlocation /copy {{\nproxy_pass http://{};\n}}\n}}\n}}\n",
            main.addr, mirror.addr
        ))
        .await;
        let response = ask(
            running.addr,
            "POST /page HTTP/1.1\r\nHost: t\r\nContent-Length: 3\r\nConnection: close\r\n\r\nabc",
        )
        .await;
        assert!(response.contains("MAIN"), "{response}");
        let saw = timeout(Duration::from_millis(800), async {
            loop {
                let ready = !main
                    .hits
                    .lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .is_empty()
                    && !mirror
                        .hits
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .is_empty();
                if ready {
                    break;
                }
                sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(saw.is_ok());
        let main_hit = main
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let mirror_hit = mirror
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        assert!(main_hit[0].contains("abc"), "{}", main_hit[0]);
        assert!(!mirror_hit[0].contains("abc"), "{}", mirror_hit[0]);
        running.stop().await;
        main.stop().await;
        mirror.stop().await;
    }

    #[tokio::test]
    async fn stage10_slice_streams_ranges_in_order() {
        let release = Arc::new(tokio::sync::watch::channel(false));
        let body = b"abcdefghij".to_vec();
        let watch = release.0.clone();
        let mock = Mock::run(move |mut socket, hits| {
            let body = body.clone();
            let mut watch = watch.subscribe();
            async move {
                let Some((head, _)) = read_message(&mut socket).await else {
                    return;
                };
                hits.lock().unwrap_or_else(|err| err.into_inner()).push(head.clone());
                let start = head
                    .lines()
                    .find_map(|line| {
                        let lower = line.to_ascii_lowercase();
                        let rest = lower.strip_prefix("range:")?;
                        let rest = rest.trim().strip_prefix("bytes=")?;
                        rest.split('-').next()?.parse::<usize>().ok()
                    })
                    .unwrap_or(0);
                if start != 0 {
                    while !*watch.borrow() {
                        if watch.changed().await.is_err() {
                            return;
                        }
                    }
                }
                let end = (start + 4).min(body.len());
                let slice = &body[start..end];
                let total = body.len();
                let last = end - 1;
                let response = format!(
                    "HTTP/1.1 206 Partial Content\r\nContent-Length: {}\r\nContent-Range: bytes {start}-{last}/{total}\r\nConnection: close\r\n\r\n",
                    slice.len()
                );
                let _ = socket.write_all(response.as_bytes()).await;
                let _ = socket.write_all(slice).await;
            }
        })
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nslice 4;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let mut socket = TcpStream::connect(running.addr).await.unwrap();
        socket
            .write_all(get_close("/file").as_bytes())
            .await
            .unwrap();
        let mut got = Vec::new();
        let partial = timeout(Duration::from_millis(800), async {
            let mut tmp = [0u8; 256];
            loop {
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
                if got.windows(4).any(|part| part == b"abcd") {
                    break;
                }
            }
        })
        .await;
        assert!(
            partial.is_ok(),
            "первый срез не пришёл до остальных: {}",
            String::from_utf8_lossy(&got)
        );
        assert!(got.windows(4).any(|part| part == b"abcd"));
        let _ = release.0.send(true);
        let rest = timeout(Duration::from_secs(2), async {
            let mut tmp = [0u8; 256];
            loop {
                if got.windows(10).any(|part| part == b"abcdefghij") {
                    break;
                }
                let n = socket.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                got.extend_from_slice(&tmp[..n]);
            }
        })
        .await;
        assert!(rest.is_ok(), "{}", String::from_utf8_lossy(&got));
        assert!(
            got.windows(10).any(|part| part == b"abcdefghij"),
            "{}",
            String::from_utf8_lossy(&got)
        );
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let ranges: Vec<String> = hits
            .iter()
            .filter_map(|head| {
                head.lines().find_map(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower
                        .strip_prefix("range:")
                        .map(|rest| rest.trim().to_string())
                })
            })
            .collect();
        assert!(ranges.len() > 1, "{ranges:?}");
        assert!(ranges.iter().any(|item| item == "bytes=0-3"), "{ranges:?}");
        assert!(ranges.iter().any(|item| item == "bytes=4-7"), "{ranges:?}");
        assert!(ranges.iter().any(|item| item == "bytes=8-9"), "{ranges:?}");
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn stage10_slice_passes_full_200_once() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nabcdefghij",
            false,
        )
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nslice 4;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let response = ask(running.addr, &get_close("/file")).await;
        assert!(response.contains("abcdefghij"), "{response}");
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn stage10_skips_uncacheable_and_serves_head_from_get() {
        let mock = Mock::run(|mut socket, hits| async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            hits.lock().unwrap_or_else(|err| err.into_inner()).push(head.clone());
            let response: &[u8] = if head.starts_with("GET /cookie") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nSet-Cookie: a=b\r\nConnection: close\r\n\r\nok"
            } else if head.starts_with("GET /nostore") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: no-store\r\nConnection: close\r\n\r\nns"
            } else if head.starts_with("GET /priv") {
                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nCache-Control: private\r\nConnection: close\r\n\r\npr"
            } else {
                b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nbody"
            };
            let _ = socket.write_all(response).await;
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let _ = ask(running.addr, &get_close("/item")).await;
        let head = ask(
            running.addr,
            "HEAD /item HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(head.contains("200"), "{head}");
        assert!(!head.contains("body"), "{head}");
        let _ = ask(running.addr, &get_close("/cookie")).await;
        let _ = ask(running.addr, &get_close("/cookie")).await;
        let _ = ask(running.addr, &get_close("/nostore")).await;
        let _ = ask(running.addr, &get_close("/nostore")).await;
        let _ = ask(running.addr, &get_close("/priv")).await;
        let _ = ask(running.addr, &get_close("/priv")).await;
        let _ = ask(
            running.addr,
            "GET /auth HTTP/1.1\r\nHost: t\r\nAuthorization: secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        let _ = ask(
            running.addr,
            "GET /auth HTTP/1.1\r\nHost: t\r\nAuthorization: secret\r\nConnection: close\r\n\r\n",
        )
        .await;
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone();
        let count = |prefix: &str| hits.iter().filter(|item| item.starts_with(prefix)).count();
        assert_eq!(count("GET /item"), 1);
        assert_eq!(count("HEAD /item"), 0);
        assert_eq!(count("GET /cookie"), 2);
        assert_eq!(count("GET /nostore"), 2);
        assert_eq!(count("GET /priv"), 2);
        assert_eq!(count("GET /auth"), 2);
        let _ = dir;
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn stage10_stale_error_and_inactive() {
        let (dir, cache) = cache_root("cache");
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nstal",
            false,
        )
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale error;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let first = ask(running.addr, &get_close("/old")).await;
        assert!(first.contains("stal"), "{first}");
        sleep(Duration::from_millis(1100)).await;
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1);
        let closed = mock.addr;
        running.stop().await;
        mock.stop().await;
        let reset = TcpListener::bind(closed).await.unwrap();
        let reset_task = tokio::spawn(async move {
            loop {
                let Ok((socket, _)) = reset.accept().await else {
                    break;
                };
                drop(socket);
            }
        });
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale error;\nproxy_pass http://{closed};\n}}\n}}\n}}\n"
        ))
        .await;
        let second = ask(running.addr, &get_close("/old")).await;
        assert!(second.contains("stal"), "{second}");
        running.stop().await;
        reset_task.abort();

        let calls = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&calls);
        let slow = Mock::run(move |mut socket, hits| {
            let seen = Arc::clone(&seen);
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
                if seen.fetch_add(1, Ordering::SeqCst) > 0 {
                    sleep(Duration::from_secs(5)).await;
                }
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nlate",
                    )
                    .await;
            }
        })
        .await;
        let (_slow_dir, slow_cache) = cache_root("slow");
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {slow_cache} keys_zone=one:1m inactive=30s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_cache_valid 200 1s;\nproxy_cache_use_stale timeout;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            slow.addr
        ))
        .await;
        let warmed = ask(running.addr, &get_close("/old")).await;
        assert!(warmed.contains("late"), "{warmed}");
        sleep(Duration::from_millis(1100)).await;
        let started = std::time::Instant::now();
        let stale = ask(running.addr, &get_close("/old")).await;
        assert!(stale.contains("late"), "{stale}");
        assert!(started.elapsed() < Duration::from_millis(2500));
        running.stop().await;
        slow.stop().await;

        let (_dir2, cache2) = cache_root("cache");
        let again = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\ngone",
            false,
        )
        .await;
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 1s;\nproxy_read_timeout 1s;\nproxy_send_timeout 1s;\nproxy_cache_path {cache2} keys_zone=one:1m inactive=1s;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            again.addr
        ))
        .await;
        let _ = ask(running.addr, &get_close("/fresh")).await;
        sleep(Duration::from_millis(1100)).await;
        let _ = ask(running.addr, &get_close("/fresh")).await;
        let hits = again
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 2, "inactive не удалил запись");
        running.stop().await;
        again.stop().await;
        let _ = dir;
    }

    fn conf_timeouts(connect: &str, read: &str, send: &str, location: &str) -> String {
        format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout {connect};\nproxy_read_timeout {read};\nproxy_send_timeout {send};\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\n{location}\n}}\n}}\n}}\n"
        )
    }

    /// Заголовки пришли, но апстрим отдал 10 из 100 байт тела и замолчал.
    /// Таймер чтения тела обязан оборвать ответ и закрыть соединение с апстримом.
    #[tokio::test]
    async fn stalled_response_body_is_cut_by_read_timeout() {
        let closed = Arc::new(AtomicU32::new(0));
        let marker = Arc::clone(&closed);
        let mock = Mock::run(move |mut socket, hits| {
            let marker = Arc::clone(&marker);
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                    .await;
                let mut tmp = [0u8; 64];
                if let Ok(Ok(0)) = timeout(Duration::from_secs(6), socket.read(&mut tmp)).await {
                    marker.fetch_add(1, Ordering::SeqCst);
                }
            }
        })
        .await;
        let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let started = Instant::now();
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
                .await
                .expect("заголовки ответа не пришли")
                .unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&raw).into_owned();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut cut = false;
        loop {
            match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    cut = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
        let elapsed = started.elapsed();
        assert!(
            cut,
            "ответ на медленном теле не оборван за 6с после старта (read_timeout=2s)"
        );
        assert!(
            elapsed < Duration::from_millis(4500),
            "обрыв слишком поздно: {elapsed:?}"
        );
        for _ in 0..100 {
            if closed.load(Ordering::SeqCst) > 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(
            closed.load(Ordering::SeqCst) > 0,
            "соединение с апстримом не закрыто после таймаута чтения тела"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Апстрим принял запрос и молчит до заголовков: 504, а не ожидание до конца окна.
    #[tokio::test]
    async fn stalled_response_headers_become_gateway_timeout() {
        // Держим сокет живым: читаем запрос и молчим дольше proxy_read_timeout.
        // (Mock::stall не читает сокет, и его параметр закрывается сразу.)
        let mock = Mock::run(|mut socket, _hits| async move {
            let mut tmp = [0u8; 1024];
            let _ = socket.read(&mut tmp).await;
            sleep(Duration::from_secs(30)).await;
        })
        .await;
        let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
        let started = Instant::now();
        let response = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        let elapsed = started.elapsed();
        assert!(response.contains("504"), "{elapsed:?} {response}");
        assert!(elapsed < Duration::from_millis(4500), "{elapsed:?}");
        running.stop().await;
        mock.stop().await;
    }

    /// Клиент шлёт заголовки и 1 байт из 10 и замолкает: срабатывает proxy_send_timeout.
    #[tokio::test]
    async fn stalled_request_body_hits_send_timeout() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&conf_timeouts(
            "2s",
            "4s",
            "1s",
            &format!("proxy_pass http://{};", mock.addr),
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"POST / HTTP/1.1\r\nHost: t\r\nContent-Length: 10\r\n\r\nx")
            .await
            .unwrap();
        let started = Instant::now();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = timeout(Duration::from_secs(5), client.read(&mut tmp))
                .await
                .expect("ответа на медленное тело запроса нет")
                .unwrap();
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        let elapsed = started.elapsed();
        let text = String::from_utf8_lossy(&raw).into_owned();
        assert!(text.contains("504"), "{text}");
        assert!(
            elapsed < Duration::from_millis(2500),
            "таймаут тела запроса сработал поздно: {elapsed:?}"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Клиент бросил соединение посреди большого ответа: прокси обязан закрыть
    /// соединение с апстримом, а не вычитывать его тело в никуда.
    #[tokio::test]
    async fn client_abort_mid_body_closes_the_upstream_connection() {
        let failed = Arc::new(AtomicU32::new(0));
        let marker = Arc::clone(&failed);
        let mock = Mock::run(move |mut socket, hits| {
            let marker = Arc::clone(&marker);
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1048576\r\n\r\n")
                    .await;
                let chunk = vec![b'x'; 8192];
                for _ in 0..128 {
                    if socket.write_all(&chunk).await.is_err() {
                        marker.fetch_add(1, Ordering::SeqCst);
                        return;
                    }
                    sleep(Duration::from_millis(2)).await;
                }
            }
        })
        .await;
        let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let mut tmp = [0u8; 256];
        let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0, "заголовки ответа не пришли");
        drop(client);
        for _ in 0..150 {
            if failed.load(Ordering::SeqCst) > 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(
            failed.load(Ordering::SeqCst) > 0,
            "апстрим дописал 1 МиБ в соединение, которое прокси не закрыл после обрыва клиента"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Апстрим отдал тело и сделал shutdown записи (FIN), а клиент читает медленно.
    /// Ответ должен дойти целиком, а соединение с апстримом — закрыться.
    #[tokio::test]
    async fn upstream_half_close_with_slow_client_completes() {
        const BIG: usize = 65536;
        let closed = Arc::new(AtomicU32::new(0));
        let marker = Arc::clone(&closed);
        let mock = Mock::run(move |mut socket, hits| {
            let marker = Arc::clone(&marker);
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                }
                let mut out = Vec::with_capacity(BIG + 80);
                out.extend_from_slice(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\nConnection: keep-alive\r\n\r\n",
                );
                out.resize(out.len() + BIG, b'y');
                let _ = socket.write_all(&out).await;
                let _ = socket.shutdown().await;
                let mut tmp = [0u8; 64];
                if let Ok(Ok(0)) = timeout(Duration::from_secs(5), socket.read(&mut tmp)).await {
                    marker.fetch_add(1, Ordering::SeqCst);
                }
            }
        })
        .await;
        let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"GET /big HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        let head_end = loop {
            let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
                .await
                .expect("заголовки ответа не пришли")
                .unwrap();
            assert!(n > 0, "обрыв до заголовков");
            raw.extend_from_slice(&tmp[..n]);
            if let Some(pos) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
                break pos + 4;
            }
        };
        let head = String::from_utf8_lossy(&raw[..head_end - 4]).into_owned();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        let mut body = raw[head_end..].to_vec();
        while body.len() < BIG {
            let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
                .await
                .expect("тело ответа не дошло при медленном чтении")
                .unwrap();
            assert!(n > 0, "обрыв тела на {} байтах", body.len());
            body.extend_from_slice(&tmp[..n]);
            sleep(Duration::from_millis(2)).await;
        }
        assert_eq!(body.len(), BIG);
        assert!(body.iter().all(|byte| *byte == b'y'));
        for _ in 0..150 {
            if closed.load(Ordering::SeqCst) > 0 {
                break;
            }
            sleep(Duration::from_millis(20)).await;
        }
        assert!(
            closed.load(Ordering::SeqCst) > 0,
            "после половины закрытия апстрима прокси не закрыл свою сторону"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Ответ без тела (Content-Length: 0) при keepalive обязан вернуть соединение в пул.
    #[tokio::test]
    async fn keepalive_reuses_the_upstream_connection_after_empty_body() {
        let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true).await;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ))
        .await;
        for _ in 0..3 {
            let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
            assert!(response.contains("200"), "{response}");
        }
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "соединение после ответа без тела не вернулось в пул"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// HEAD: в ответе Content-Length: 100, но тела нет. hyper такое тело не опрашивает.
    #[tokio::test]
    async fn keepalive_reuses_the_upstream_connection_after_head() {
        let mock = Mock::run(|mut socket, hits| async move {
            loop {
                let Some((head, _)) = read_message(&mut socket).await else {
                    break;
                };
                let head_only = head.starts_with("HEAD ");
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
                let response: &[u8] = if head_only {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n"
                } else {
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                };
                if socket.write_all(response).await.is_err() {
                    break;
                }
            }
        })
        .await;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"HEAD / HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 512];
        loop {
            let n = timeout(Duration::from_secs(3), client.read(&mut tmp))
                .await
                .expect("HEAD: нет заголовков ответа")
                .unwrap();
            assert!(n > 0, "HEAD: обрыв до заголовков");
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        let head = String::from_utf8_lossy(&raw).into_owned();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        drop(client);
        let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "{response}"
        );
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "соединение после HEAD не вернулось в пул"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Chunked-ответ с трейлерами: после кадра трейлеров соединение должно вернуться в пул.
    #[tokio::test]
    async fn keepalive_reuses_the_upstream_connection_after_chunked_trailers() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-End: yes\r\n\r\n",
            true,
        )
        .await;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ))
        .await;
        for _ in 0..3 {
            let response = ask(running.addr, "GET / HTTP/1.1\r\nHost: t\r\n\r\n").await;
            assert!(
                response.contains("200") && response.contains("ok"),
                "{response}"
            );
        }
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "соединение после chunked-ответа с трейлерами не вернулось в пул"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Таймаут тела при keepalive: соединение с апстримом не должно вернуться в пул.
    #[tokio::test]
    async fn keepalive_body_timeout_is_not_returned_to_the_pool() {
        let mock = Mock::run(|mut socket, hits| async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let slow = head.starts_with("GET /slow");
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            if slow {
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                    .await;
                let mut tmp = [0u8; 16];
                let _ = timeout(Duration::from_secs(8), socket.read(&mut tmp)).await;
            } else {
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                    .await;
                let mut tmp = [0u8; 16];
                let _ = timeout(Duration::from_secs(2), socket.read(&mut tmp)).await;
            }
        })
        .await;
        let running = Running::boot(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let mut tmp = [0u8; 1024];
        loop {
            let n = timeout(Duration::from_secs(4), client.read(&mut tmp))
                .await
                .expect("заголовки ответа не пришли")
                .unwrap();
            assert!(n > 0, "обрыв до заголовков");
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(4).any(|part| part == b"\r\n\r\n") {
                break;
            }
        }
        assert!(String::from_utf8_lossy(&raw).starts_with("HTTP/1.1 200"));
        let mut cut = false;
        loop {
            match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
                Ok(Ok(0)) | Ok(Err(_)) => {
                    cut = true;
                    break;
                }
                Ok(Ok(_)) => continue,
                Err(_) => break,
            }
        }
        assert!(cut, "медленное тело не оборвано по таймауту");
        drop(client);
        let response = ask(running.addr, "GET /ok HTTP/1.1\r\nHost: t\r\n\r\n").await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "после таймаута тела здоровый запрос не прошёл: {response}"
        );
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            2,
            "таймаутнутое соединение вернулось в пул"
        );
        running.stop().await;
        mock.stop().await;
    }

    /// Все worker_connections заняты запросами, зависшими на теле ответа.
    /// Каждый должен быть оборван proxy_read_timeout, а слоты — освободиться.
    #[tokio::test]
    async fn concurrent_body_timeouts_release_connection_slots() {
        let mock = Mock::run(|mut socket, hits| async move {
            let Some((head, _)) = read_message(&mut socket).await else {
                return;
            };
            let slow = head.starts_with("GET /slow");
            hits.lock()
                .unwrap_or_else(|err| err.into_inner())
                .push(head);
            if slow {
                let _ = socket
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n0123456789")
                    .await;
                let mut tmp = [0u8; 16];
                let _ = timeout(Duration::from_secs(6), socket.read(&mut tmp)).await;
            } else {
                let _ = socket
                    .write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
            }
        })
        .await;
        let running = Running::boot(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
        let mut clients = Vec::new();
        for _ in 0..64 {
            let mut client = TcpStream::connect(running.addr).await.unwrap();
            client
                .write_all(b"GET /slow HTTP/1.1\r\nHost: t\r\n\r\n")
                .await
                .unwrap();
            clients.push(client);
        }
        for (index, mut client) in clients.into_iter().enumerate() {
            let mut tmp = [0u8; 512];
            let mut cut = false;
            loop {
                match timeout(Duration::from_secs(6), client.read(&mut tmp)).await {
                    Ok(Ok(0)) | Ok(Err(_)) => {
                        cut = true;
                        break;
                    }
                    Ok(Ok(_)) => continue,
                    Err(_) => break,
                }
            }
            assert!(cut, "клиент {index} не дождался обрыва после таймаута");
        }
        sleep(Duration::from_millis(200)).await;
        let response = ask(
            running.addr,
            "GET /ok HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "после 64 таймаутов тела сервер не принимает новые соединения (слоты не освободились): {response}"
        );
        running.stop().await;
        mock.stop().await;
    }

    fn cached_payload_with(status: u16, fresh_until: u64, body: &[u8]) -> Vec<u8> {
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        if let Ok(value) = HeaderValue::from_str(&body.len().to_string()) {
            headers.insert(header::CONTENT_LENGTH, value);
        }
        encode_entry(status, fresh_until, &headers, body).unwrap()
    }

    fn cached_payload(body: &[u8]) -> Vec<u8> {
        cached_payload_with(200, u64::MAX, body)
    }

    fn found_bytes(found: &Found) -> &[u8] {
        match &found.body {
            FoundBody::Bytes(bytes) => bytes,
            FoundBody::File(_) => panic!("ожидались буферизованные байты"),
        }
    }

    fn large_body(len: usize, seed: u8) -> Vec<u8> {
        (0..len).map(|index| (index % 251) as u8 ^ seed).collect()
    }

    async fn boot_with_cache(text: &str) -> (Running, Arc<CacheZone>) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let zone = config
            .sites
            .iter()
            .flat_map(|site| site.locations.iter())
            .find_map(|location| {
                location
                    .proxy
                    .as_ref()
                    .and_then(|proxy| proxy.cache.clone())
            })
            .expect("cache zone не найден в конфиге");
        let server = crate::server::Server::bind(config).await.unwrap();
        let addr = server.local_addr();
        let shutdown = CancellationToken::new();
        let token = shutdown.clone();
        let task = tokio::spawn(async move {
            server.serve(token).await.unwrap();
        });
        (
            Running {
                addr,
                shutdown,
                task,
            },
            zone,
        )
    }

    async fn stream_store_direct(zone: &Arc<CacheZone>, key: &str, body: Bytes, chunk: usize) {
        let hash = cache_hash(key);
        let path = zone.file_path(&hash).unwrap();
        let parent = path.parent().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&body.len().to_string()).unwrap(),
        );
        let header = encode_header(200, u64::MAX, &headers).unwrap();
        let total_size = header.len() as u64 + body.len() as u64;
        let serial = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
        let (tx, rx) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
        let finalize = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn(run_stream_store(
            StreamSetup {
                zone: Arc::clone(zone),
                path,
                tmp,
                header,
                total_size,
                expected: Some(body.len() as u64),
                content_length_offset: None,
                ttl_ms: u64::MAX,
            },
            rx,
            Arc::clone(&finalize),
        ));
        let mut offset = 0;
        while offset < body.len() {
            let end = (offset + chunk).min(body.len());
            tx.send(body.slice(offset..end)).await.unwrap();
            offset = end;
        }
        finalize.store(true, Ordering::Release);
        drop(tx);
        handle.await.unwrap();
    }

    async fn stream_store_direct_unknown(
        zone: &Arc<CacheZone>,
        key: &str,
        body: Bytes,
        chunk: usize,
    ) {
        let hash = cache_hash(key);
        let path = zone.file_path(&hash).unwrap();
        let parent = path.parent().unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_static("00000000000000000000"),
        );
        let header = encode_header(200, u64::MAX, &headers).unwrap();
        let content_length_offset = content_length_value_offset(&header).unwrap();
        let total_size = header.len() as u64;
        let serial = NEXT_TMP.fetch_add(1, Ordering::Relaxed);
        let tmp = parent.join(format!(".{hash}.{}.{serial}.tmp", std::process::id()));
        let (tx, rx) = tokio::sync::mpsc::channel(STREAM_WRITE_QUEUE);
        let finalize = Arc::new(AtomicBool::new(false));
        let handle = tokio::spawn(run_stream_store(
            StreamSetup {
                zone: Arc::clone(zone),
                path,
                tmp,
                header,
                total_size,
                expected: None,
                content_length_offset: Some(content_length_offset),
                ttl_ms: u64::MAX,
            },
            rx,
            Arc::clone(&finalize),
        ));
        let mut offset = 0;
        while offset < body.len() {
            let end = (offset + chunk).min(body.len());
            if tx.send(body.slice(offset..end)).await.is_err() {
                break;
            }
            offset = end;
        }
        finalize.store(true, Ordering::Release);
        drop(tx);
        handle.await.unwrap();
    }

    async fn disk_entry_body(zone: &Arc<CacheZone>, key: &str) -> Vec<u8> {
        let path = zone.file_path(&cache_hash(key)).unwrap();
        let file = tokio::fs::File::open(&path).await.unwrap();
        let file_len = file.metadata().await.unwrap().len();
        let mut reader = BufReader::new(file);
        let header = read_entry_header(&mut reader).await.expect("cache header");
        let body_len = (file_len - header.body_offset) as usize;
        assert_eq!(
            declared_content_length(&header.headers),
            Some(Some(body_len as u64))
        );
        let mut body = vec![0u8; body_len];
        reader.read_exact(&mut body).await.unwrap();
        body
    }

    async fn disk_entry_body_from_file(cache_dir: &std::path::Path) -> Vec<u8> {
        let files = files_under(cache_dir);
        assert_eq!(files.len(), 1);
        let file = tokio::fs::File::open(&files[0]).await.unwrap();
        let file_len = file.metadata().await.unwrap().len();
        let mut reader = BufReader::new(file);
        let header = read_entry_header(&mut reader).await.expect("cache header");
        let body_len = (file_len - header.body_offset) as usize;
        assert_eq!(
            declared_content_length(&header.headers),
            Some(Some(body_len as u64))
        );
        let mut body = vec![0u8; body_len];
        reader.read_exact(&mut body).await.unwrap();
        body
    }

    fn chunked_response(body: &[u8], chunk: usize) -> Vec<u8> {
        let mut out =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        for part in body.chunks(chunk) {
            out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
            out.extend_from_slice(part);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
        out
    }

    #[tokio::test]
    async fn cache_zone_async_store_lookup_roundtrip() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            1024 * 1024,
            root.clone(),
            Some(1024 * 1024),
            None,
            vec![2, 2],
        );
        let payload = cached_payload(b"roundtrip");
        zone.store("the-key", &payload).await;
        let found = zone.lookup("the-key", true).await.expect("cache hit");
        assert!(found.fresh);
        assert_eq!(found.status, 200);
        assert!(matches!(found.body, FoundBody::Bytes(_)));
        assert_eq!(found_bytes(&found), b"roundtrip");
        assert!(zone.lookup("missing", true).await.is_none());
        let path = zone.file_path(&cache_hash("the-key")).unwrap();
        assert!(path.starts_with(&root));
        assert!(tokio::fs::metadata(&path).await.is_ok());
        assert_hash_files(&root);
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.total, payload.len() as u64);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cache_store_and_lookup_never_expose_partial_entries() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let max = 64 * 1024;
        let zone = CacheZone::open(
            "one".to_string(),
            1024 * 1024,
            root.clone(),
            Some(max),
            None,
            vec![1, 2],
        );
        let payloads: Vec<Vec<u8>> = (0..4)
            .map(|index| {
                let body = vec![b'a' + index as u8; 2048 + index * 64];
                cached_payload(&body)
            })
            .collect();
        let mut tasks = Vec::new();
        for _round in 0..12 {
            for payload in &payloads {
                let zone = Arc::clone(&zone);
                let payload = payload.clone();
                tasks.push(tokio::spawn(async move {
                    zone.store("shared", &payload).await;
                }));
            }
            let zone = Arc::clone(&zone);
            tasks.push(tokio::spawn(async move {
                for _ in 0..24 {
                    if let Some(found) = zone.lookup("shared", true).await {
                        let body = found_bytes(&found);
                        let len = body.len();
                        assert!(
                            matches!(len, 2048 | 2112 | 2176 | 2240),
                            "частичное тело: {len}"
                        );
                        let first = body[0];
                        assert!(
                            body.iter().all(|byte| *byte == first),
                            "смешанное тело: {len} байт"
                        );
                    }
                    tokio::task::yield_now().await;
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let found = zone
            .lookup("shared", true)
            .await
            .expect("запись должна остаться");
        assert!(matches!(
            found_bytes(&found).len(),
            2048 | 2112 | 2176 | 2240
        ));
        let files = files_under(&root);
        assert_hash_files(&root);
        let on_disk: u64 = files
            .iter()
            .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
            .sum();
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), files.len());
        // При параллельной записи одного ключа rename и commit разных store
        // могут перемежаться: индекс отражает последний commit, а файл —
        // последний rename. Оба значения обязаны быть одним из записанных
        // полных entry, а не частичной записью.
        assert!(payloads
            .iter()
            .any(|payload| payload.len() as u64 == on_disk));
        assert!(payloads
            .iter()
            .any(|payload| payload.len() as u64 == state.total));
        assert!(state.total <= max);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_cache_stores_respect_max_size() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let max = 4096;
        let zone = CacheZone::open(
            "one".to_string(),
            1024 * 1024,
            root.clone(),
            Some(max),
            None,
            vec![1, 1],
        );
        let mut tasks = Vec::new();
        for index in 0..32usize {
            let zone = Arc::clone(&zone);
            tasks.push(tokio::spawn(async move {
                let body = vec![b'x'; 600 + index % 5 * 20];
                let payload = cached_payload(&body);
                zone.store(&format!("key-{index}"), &payload).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let files = files_under(&root);
        assert_hash_files(&root);
        let on_disk: u64 = files
            .iter()
            .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
            .sum();
        assert!(on_disk <= max, "кэш вырос до {on_disk}");
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), files.len());
        assert_eq!(state.total, on_disk);
        assert!(state.total <= max);
    }

    #[tokio::test]
    async fn cache_zone_scans_existing_files_before_eviction() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            1024 * 1024,
            root.clone(),
            Some(3000),
            None,
            vec![2],
        );
        let old = cached_payload(&vec![b'o'; 2200]);
        let old_path = zone.file_path(&cache_hash("old")).unwrap();
        tokio::fs::create_dir_all(old_path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&old_path, &old).await.unwrap();
        let new = cached_payload(&vec![b'n'; 2200]);
        zone.store("new", &new).await;
        assert!(zone.lookup("old", true).await.is_none());
        assert!(zone.lookup("new", true).await.is_some());
        assert!(!old_path.exists());
        assert_hash_files(&root);
        let state = lock(&zone.state);
        assert_eq!(state.pending, 0);
        assert_eq!(state.entries.len(), 1);
        assert_eq!(state.total, new.len() as u64);
    }

    #[tokio::test]
    async fn cache_hits_stream_large_bodies_and_keep_small_buffered() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            CACHE_STREAM_THRESHOLD,
            root,
            Some(8 * 1024 * 1024),
            None,
            vec![2],
        );
        let small: &[u8] = b"small-body";
        zone.store("small", &cached_payload(small)).await;
        let found = zone.lookup("small", true).await.expect("small hit");
        assert!(matches!(found.body, FoundBody::Bytes(_)));
        assert_eq!(found.body_len, small.len() as u64);
        let response = response_from_cache(found, &Method::GET);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            small.len().to_string()
        );
        let got = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&got[..], small);

        let threshold = vec![b'b'; CACHE_STREAM_THRESHOLD as usize];
        zone.store("at-threshold", &cached_payload(&threshold))
            .await;
        let found = zone
            .lookup("at-threshold", true)
            .await
            .expect("threshold hit");
        assert!(matches!(found.body, FoundBody::Bytes(_)));
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&got[..], &threshold[..]);

        let body = large_body(CACHE_STREAM_THRESHOLD as usize * 4 + 123, 7);
        let payload = cached_payload(&body);
        zone.store("large", &payload).await;
        let found = zone.lookup("large", true).await.expect("large hit");
        assert_eq!(found.body_len, body.len() as u64);
        assert!(
            matches!(found.body, FoundBody::File(_)),
            "большое тело должно идти потоком"
        );
        let response = response_from_cache(found, &Method::GET);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            body.len().to_string()
        );
        let got = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(got.len(), body.len());
        assert_eq!(&got[..], &body[..]);

        let over = large_body(CACHE_STREAM_THRESHOLD as usize + 1, 11);
        zone.store("over", &cached_payload(&over)).await;
        let found = zone.lookup("over", true).await.expect("over threshold hit");
        assert!(matches!(found.body, FoundBody::File(_)));
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&got[..], &over[..]);
    }

    #[tokio::test]
    async fn cache_large_head_returns_empty_body_without_streaming() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            CACHE_STREAM_THRESHOLD,
            root,
            Some(4 * 1024 * 1024),
            None,
            vec![1],
        );
        let body = large_body(300 * 1024, 3);
        zone.store("large", &cached_payload(&body)).await;

        let head = zone.lookup("large", false).await.expect("head hit");
        assert_eq!(head.body_len, body.len() as u64);
        match &head.body {
            FoundBody::Bytes(bytes) => assert!(bytes.is_empty()),
            FoundBody::File(_) => panic!("HEAD не должен открывать поток тела"),
        }
        let response = response_from_cache(head, &Method::HEAD);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            body.len().to_string()
        );
        let got = response.into_body().collect().await.unwrap().to_bytes();
        assert!(got.is_empty());

        let found = zone.lookup("large", true).await.expect("get hit");
        assert!(matches!(found.body, FoundBody::File(_)));
        let response = response_from_cache(found, &Method::HEAD);
        let length = response
            .headers()
            .get(header::CONTENT_LENGTH)
            .unwrap()
            .to_str()
            .unwrap()
            .to_string();
        let got = response.into_body().collect().await.unwrap().to_bytes();
        assert!(got.is_empty());
        assert_eq!(length, body.len().to_string());
    }

    #[tokio::test]
    async fn cache_large_stream_survives_delete_and_replace_after_lookup() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            CACHE_STREAM_THRESHOLD,
            root,
            Some(8 * 1024 * 1024),
            None,
            vec![1],
        );
        let body = large_body(384 * 1024 + 7, 5);
        zone.store("large", &cached_payload(&body)).await;
        let found = zone.lookup("large", true).await.expect("large hit");
        assert!(matches!(found.body, FoundBody::File(_)));
        let path = zone.file_path(&cache_hash("large")).unwrap();
        let _ = tokio::fs::remove_file(&path).await;
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&got[..], &body[..]);

        zone.store("large", &cached_payload(&body)).await;
        let found = zone.lookup("large", true).await.expect("second hit");
        let replacement = large_body(300 * 1024, 9);
        zone.store("large", &cached_payload(&replacement)).await;
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(
            &got[..],
            &body[..],
            "открытый поток не должен смешиваться с новой записью"
        );
    }

    #[tokio::test]
    async fn truncated_cache_entry_is_rejected_and_short_stream_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            CACHE_STREAM_THRESHOLD,
            root,
            Some(4 * 1024 * 1024),
            None,
            vec![1],
        );
        let body = large_body(200 * 1024, 2);
        let payload = cached_payload(&body);
        zone.store("large", &payload).await;
        let path = zone.file_path(&cache_hash("large")).unwrap();
        let file = tokio::fs::OpenOptions::new()
            .write(true)
            .open(&path)
            .await
            .unwrap();
        file.set_len(payload.len() as u64 - 1000).await.unwrap();
        drop(file);
        assert!(
            zone.lookup("large", true).await.is_none(),
            "усечённая запись не должна отдаваться"
        );

        let short_path = dir.path().join("short");
        tokio::fs::write(&short_path, b"short").await.unwrap();
        let short_file = tokio::fs::File::open(&short_path).await.unwrap();
        let short_body = CacheFileBody::new(BufReader::new(short_file), 10);
        let err = match short_body.collect().await {
            Ok(_) => panic!("усечённый поток не должен завершиться успешно"),
            Err(err) => err,
        };
        assert_eq!(err.kind(), ErrorKind::UnexpectedEof);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_large_cache_hits_stream_complete_bodies() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            CACHE_STREAM_THRESHOLD,
            root,
            Some(8 * 1024 * 1024),
            None,
            vec![2, 2],
        );
        let expected = Arc::new(large_body(512 * 1024 + 17, 13));
        let payload = cached_payload(&expected);
        zone.store("large", &payload).await;
        let mut tasks = Vec::new();
        for _ in 0..8 {
            let zone = Arc::clone(&zone);
            let expected = Arc::clone(&expected);
            tasks.push(tokio::spawn(async move {
                for _ in 0..3 {
                    let found = zone.lookup("large", true).await.expect("large hit");
                    assert!(matches!(found.body, FoundBody::File(_)));
                    let response = response_from_cache(found, &Method::GET);
                    let length = response
                        .headers()
                        .get(header::CONTENT_LENGTH)
                        .unwrap()
                        .to_str()
                        .unwrap()
                        .to_string();
                    assert_eq!(length, expected.len().to_string());
                    let got = response.into_body().collect().await.unwrap().to_bytes();
                    assert_eq!(got.len(), expected.len());
                    assert_eq!(&got[..], expected.as_slice());
                }
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn stage10_large_cache_hit_streams_end_to_end() {
        let size = 256 * 1024 + 37;
        let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        response.extend_from_slice(&body);
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let running = Running::boot(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:64k max_size=2m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        for _ in 0..2 {
            let response = ask(running.addr, &get_close("/big")).await;
            let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
            let head = &response[..split];
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert!(
                head.to_ascii_lowercase()
                    .contains(&format!("content-length: {size}")),
                "{head}"
            );
            assert_eq!(response.len() - split - 4, size);
            assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
        running.stop().await;
        mock.stop().await;
        let _ = dir;
    }

    #[tokio::test]
    async fn hot_tier_serves_after_disk_file_removed() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            64 * 1024,
            root,
            Some(1024 * 1024),
            None,
            vec![1],
        );
        let body = large_body(8 * 1024, 21);
        zone.store("hot", &cached_payload(&body)).await;
        let stats = zone.stats();
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, body.len() as u64);
        assert_eq!(stats.hot_inserted, 1);
        let path = zone.file_path(&cache_hash("hot")).unwrap();
        tokio::fs::remove_file(&path).await.unwrap();

        let before = zone.stats();
        let found = zone
            .lookup("hot", true)
            .await
            .expect("hot hit после удаления файла");
        assert_eq!(found_bytes(&found), body.as_slice());
        assert_eq!(found.status, 200);
        assert_eq!(
            found
                .headers
                .get(header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            body.len().to_string()
        );
        let after = zone.stats();
        assert_eq!(after.hot_hits, before.hot_hits + 1);
        assert_eq!(after.disk_hits, before.disk_hits);
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&got[..], body.as_slice());
        assert!(!path.exists());
        let _ = zone.lookup("hot", true).await.expect("hot hit повторно");
        assert_eq!(zone.stats().hot_hits, before.hot_hits + 2);
    }

    #[tokio::test]
    async fn metrics_snapshot_reports_real_cache_stats() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_cache_path {} keys_zone=one:1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{ proxy_cache one; proxy_pass http://127.0.0.1:1; }}\n}}\n}}\n",
            root.display()
        );
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let zone = config.sites[0].locations[0]
            .proxy
            .as_ref()
            .unwrap()
            .cache
            .clone()
            .unwrap();
        let store_before =
            crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheStore);
        let lookup_before =
            crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheLookup);
        let body = large_body(8 * 1024, 21);
        zone.store("hot", &cached_payload(&body)).await;
        let found = zone.lookup("hot", true).await.expect("hot hit");
        assert_eq!(found_bytes(&found), body.as_slice());
        let store_after =
            crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheStore);
        let lookup_after =
            crate::metrics::histogram_snapshot(crate::metrics::HistogramKind::CacheLookup);
        assert!(
            store_after.count > store_before.count,
            "store: before={store_before:?}, after={store_after:?}"
        );
        assert!(
            lookup_after.count > lookup_before.count,
            "lookup: before={lookup_before:?}, after={lookup_after:?}"
        );
        let stats = zone.stats();
        assert_eq!(stats.hot_inserted, 1);
        assert_eq!(stats.hot_hits, 1);
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, body.len() as u64);

        let live = crate::extra::Live::new();
        let json: serde_json::Value =
            serde_json::from_str(&crate::metrics::snapshot_json(&live, &config)).unwrap();
        let caches = json["caches"].as_array().unwrap();
        assert_eq!(caches.len(), 1, "{json}");
        assert_eq!(caches[0]["name"], "one", "{json}");
        let reported = &caches[0]["stats"];
        for (field, expected) in [
            ("hot_hits", stats.hot_hits),
            ("disk_hits", stats.disk_hits),
            ("hot_inserted", stats.hot_inserted),
            ("hot_evicted", stats.hot_evicted),
            ("hot_replaced", stats.hot_replaced),
            ("hot_expired", stats.hot_expired),
            ("hot_bytes", stats.hot_bytes),
            ("hot_entries", stats.hot_entries),
            ("hot_budget", stats.hot_budget),
            ("hot_max_entry", stats.hot_max_entry),
        ] {
            assert_eq!(reported[field].as_u64(), Some(expected), "{field}: {json}");
        }
    }

    #[tokio::test]
    async fn cold_disk_hit_warms_hot_tier() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            256 * 1024,
            root,
            Some(2 * 1024 * 1024),
            None,
            vec![1, 1],
        );
        let body = large_body(CACHE_STREAM_THRESHOLD as usize + 4096, 33);
        let payload = cached_payload(&body);
        let path = zone.file_path(&cache_hash("cold")).unwrap();
        tokio::fs::create_dir_all(path.parent().unwrap())
            .await
            .unwrap();
        tokio::fs::write(&path, &payload).await.unwrap();
        assert_eq!(zone.stats().hot_entries, 0);

        let first = zone.lookup("cold", true).await.expect("cold disk hit");
        assert!(
            matches!(first.body, FoundBody::Bytes(_)),
            "прогрев >64 КиБ читает тело в Bytes"
        );
        assert_eq!(found_bytes(&first), body.as_slice());
        let stats = zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_hits, 0);
        assert_eq!(stats.hot_inserted, 1);
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, body.len() as u64);

        tokio::fs::remove_file(&path).await.unwrap();
        let second = zone.lookup("cold", true).await.expect("warm hot hit");
        assert_eq!(found_bytes(&second), body.as_slice());
        let stats = zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_hits, 1);
    }

    #[tokio::test]
    async fn hot_tier_lru_eviction_keeps_disk_and_access_protects() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let body_len = 1000usize;
        let zone = CacheZone::open(
            "one".to_string(),
            (2 * body_len) as u64,
            root,
            Some(1024 * 1024),
            None,
            vec![1],
        );
        let body_a = large_body(body_len, 1);
        let body_b = large_body(body_len, 2);
        let body_c = large_body(body_len, 3);
        zone.store("a", &cached_payload(&body_a)).await;
        zone.store("b", &cached_payload(&body_b)).await;
        assert_eq!(zone.stats().hot_entries, 2);
        assert_eq!(zone.stats().hot_bytes, (2 * body_len) as u64);

        // Обращение к "a" делает её новее "b": следующая вставка вытеснит "b".
        let hit_a = zone.lookup("a", true).await.expect("a hot hit");
        assert_eq!(found_bytes(&hit_a), body_a.as_slice());
        assert_eq!(zone.stats().hot_hits, 1);

        zone.store("c", &cached_payload(&body_c)).await;
        let stats = zone.stats();
        assert_eq!(stats.hot_entries, 2);
        assert_eq!(stats.hot_bytes, (2 * body_len) as u64);
        assert_eq!(stats.hot_evicted, 1);
        assert_eq!(stats.hot_inserted, 3);
        let path_b = zone.file_path(&cache_hash("b")).unwrap();
        assert!(
            tokio::fs::metadata(&path_b).await.is_ok(),
            "hot eviction не удаляет файл с диска"
        );

        let hit_a = zone.lookup("a", true).await.expect("a осталась в RAM");
        assert_eq!(found_bytes(&hit_a), body_a.as_slice());
        assert_eq!(zone.stats().hot_hits, 2);
        assert_eq!(zone.stats().disk_hits, 0);

        let found_b = zone
            .lookup("b", true)
            .await
            .expect("b поднимается с диска после hot eviction");
        assert_eq!(found_bytes(&found_b), body_b.as_slice());
        let stats = zone.stats();
        assert_eq!(stats.hot_hits, 2);
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_inserted, 4);
        assert_eq!(stats.hot_evicted, 2);
        assert_eq!(stats.hot_entries, 2);
        assert_eq!(stats.hot_bytes, (2 * body_len) as u64);
        let found_b_again = zone.lookup("b", true).await.expect("b теперь hot");
        assert_eq!(found_bytes(&found_b_again), body_b.as_slice());
        assert_eq!(zone.stats().hot_hits, 3);
        assert_eq!(zone.stats().disk_hits, 1);
    }

    #[tokio::test]
    async fn hot_tier_skips_entries_over_budget_or_entry_limit() {
        let dir = tempfile::tempdir().unwrap();
        let budget_zone = CacheZone::open(
            "one".to_string(),
            64 * 1024,
            dir.path().join("budget"),
            Some(4 * 1024 * 1024),
            None,
            vec![1],
        );
        let body = large_body(256 * 1024, 7);
        budget_zone.store("big", &cached_payload(&body)).await;
        let stats = budget_zone.stats();
        assert_eq!(stats.hot_entries, 0);
        assert_eq!(stats.hot_inserted, 0);
        assert_eq!(stats.hot_bytes, 0);
        let found = budget_zone.lookup("big", true).await.expect("disk hit");
        assert!(matches!(found.body, FoundBody::File(_)));
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&got[..], body.as_slice());
        let stats = budget_zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_entries, 0);

        let cap_zone = CacheZone::open(
            "two".to_string(),
            4 * 1024 * 1024,
            dir.path().join("cap"),
            Some(4 * 1024 * 1024),
            None,
            vec![1],
        );
        assert_eq!(cap_zone.stats().hot_max_entry, CACHE_HOT_MAX_ENTRY);
        let huge = large_body(CACHE_HOT_MAX_ENTRY as usize + 1, 9);
        cap_zone.store("huge", &cached_payload(&huge)).await;
        let stats = cap_zone.stats();
        assert_eq!(stats.hot_entries, 0);
        assert_eq!(stats.hot_inserted, 0);
        assert_eq!(stats.hot_max_entry, CACHE_HOT_MAX_ENTRY);
        let found = cap_zone.lookup("huge", true).await.expect("disk hit huge");
        assert!(matches!(found.body, FoundBody::File(_)));
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(&got[..], huge.as_slice());
        let stats = cap_zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_entries, 0);
    }

    #[tokio::test]
    async fn hot_tier_overwrite_replaces_body_and_freshness() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            64 * 1024,
            root.clone(),
            Some(1024 * 1024),
            None,
            vec![1],
        );
        let old_body: &[u8] = b"old-hot-body";
        zone.store("same", &cached_payload_with(200, u64::MAX, old_body))
            .await;
        let found = zone.lookup("same", true).await.expect("old hot hit");
        assert_eq!(found_bytes(&found), old_body);
        assert!(found.fresh);
        let before = zone.stats();
        assert_eq!(before.hot_entries, 1);

        let new_body: &[u8] = b"new-hot-body-with-another-length";
        zone.store("same", &cached_payload_with(200, 0, new_body))
            .await;
        let after = zone.stats();
        assert_eq!(after.hot_entries, 1);
        assert_eq!(after.hot_bytes, new_body.len() as u64);
        assert_eq!(after.hot_replaced, 1);
        assert_eq!(after.hot_inserted, before.hot_inserted + 1);
        let found = zone.lookup("same", true).await.expect("new hot hit");
        assert_eq!(found_bytes(&found), new_body);
        assert!(!found.fresh, "новый TTL должен заменить старый");
        assert_eq!(zone.stats().hot_hits, before.hot_hits + 1);

        let disk_zone = CacheZone::open(
            "one".to_string(),
            64 * 1024,
            root,
            Some(1024 * 1024),
            None,
            vec![1],
        );
        let from_disk = disk_zone
            .lookup("same", true)
            .await
            .expect("new body on disk");
        assert_eq!(found_bytes(&from_disk), new_body);
        assert!(!from_disk.fresh);
        assert_eq!(disk_zone.stats().disk_hits, 1);
        assert_eq!(disk_zone.stats().hot_inserted, 1);
    }

    #[tokio::test]
    async fn hot_tier_head_returns_empty_body_with_status_and_length() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            1024 * 1024,
            root,
            Some(4 * 1024 * 1024),
            None,
            vec![1],
        );
        let body = large_body(128 * 1024, 15);
        zone.store("head", &cached_payload(&body)).await;
        let before = zone.stats();
        assert_eq!(before.hot_entries, 1);
        assert_eq!(before.hot_bytes, body.len() as u64);

        let found = zone.lookup("head", false).await.expect("hot head hit");
        assert_eq!(found.body_len, body.len() as u64);
        match &found.body {
            FoundBody::Bytes(bytes) => assert!(bytes.is_empty()),
            FoundBody::File(_) => panic!("HEAD не должен открывать поток"),
        }
        let response = response_from_cache(found, &Method::HEAD);
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .unwrap()
                .to_str()
                .unwrap(),
            body.len().to_string()
        );
        let got = response.into_body().collect().await.unwrap().to_bytes();
        assert!(got.is_empty());
        let after = zone.stats();
        assert_eq!(after.hot_hits, before.hot_hits + 1);
        assert_eq!(after.disk_hits, 0);
        assert_eq!(after.hot_bytes, before.hot_bytes);
        assert_eq!(after.hot_entries, 1);
    }

    fn assert_hot_accounting(zone: &CacheZone, budget: u64) {
        let state = lock(&zone.state);
        let sum = state.hot.values().map(|entry| entry.body_len).sum::<u64>();
        assert_eq!(state.hot_bytes, sum, "hot_bytes не равен сумме body_len");
        assert!(
            state.hot_bytes <= budget,
            "hot_bytes {} больше бюджета {budget}",
            state.hot_bytes
        );
    }

    #[tokio::test]
    async fn hot_tier_boundaries_and_header_overhead_count_only_payload() {
        let dir = tempfile::tempdir().unwrap();
        let budget = 4 * 1024 * 1024;
        let zone = CacheZone::open(
            "one".to_string(),
            budget,
            dir.path().join("cache"),
            Some(16 * 1024 * 1024),
            None,
            vec![1],
        );
        let cases = [
            ("b64", 64 * 1024usize, 1u8),
            ("b64p1", 64 * 1024 + 1, 2),
            ("b1m", 1024 * 1024, 3),
            ("b1mp1", 1024 * 1024 + 1, 4),
        ];
        let mut bodies = Vec::new();
        for (key, len, seed) in cases {
            let body = large_body(len, seed);
            zone.store(key, &cached_payload(&body)).await;
            bodies.push((key, body));
        }
        let expected_hot = (64 * 1024 + (64 * 1024 + 1) + 1024 * 1024) as u64;
        let stats = zone.stats();
        assert_eq!(stats.hot_entries, 3);
        assert_eq!(stats.hot_inserted, 3);
        assert_eq!(stats.hot_bytes, expected_hot);
        assert_hot_accounting(&zone, budget);

        for (key, body) in &bodies {
            let found = zone.lookup(key, true).await.expect("lookup boundary");
            if body.len() == 1024 * 1024 + 1 {
                assert_eq!(found.source, FoundSource::Disk, "{key}");
                let got = response_from_cache(found, &Method::GET)
                    .into_body()
                    .collect()
                    .await
                    .unwrap()
                    .to_bytes();
                assert_eq!(got.as_ref(), body.as_slice(), "{key}");
            } else {
                assert_eq!(found.source, FoundSource::Hot, "{key}");
                assert!(matches!(found.body, FoundBody::Bytes(_)), "{key}");
                assert_eq!(found_bytes(&found), body.as_slice(), "{key}");
                assert_eq!(found.body_len, body.len() as u64, "{key}");
            }
        }
        let stats = zone.stats();
        assert_eq!(stats.hot_hits, 3);
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_entries, 3);
        assert_eq!(stats.hot_bytes, expected_hot);

        let header_body = large_body(4096, 77);
        let padding = "h".repeat(32 * 1024);
        let mut headers = HeaderMap::new();
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        headers.insert(
            header::CONTENT_LENGTH,
            HeaderValue::from_str(&header_body.len().to_string()).unwrap(),
        );
        headers.insert(
            header::HeaderName::from_static("x-padding"),
            HeaderValue::from_str(&padding).unwrap(),
        );
        let encoded = encode_entry(200, u64::MAX, &headers, &header_body).unwrap();
        assert!(encoded.len() >= header_body.len() + padding.len());
        zone.store("header-heavy", &encoded).await;
        let weighted = expected_hot + header_body.len() as u64;
        let stats = zone.stats();
        assert_eq!(stats.hot_entries, 4);
        assert_eq!(
            stats.hot_bytes, weighted,
            "HeaderMap и заголовки entry не входят в hot_bytes"
        );
        assert_hot_accounting(&zone, budget);
        let found = zone
            .lookup("header-heavy", true)
            .await
            .expect("hot entry с большим заголовком");
        assert_eq!(found.source, FoundSource::Hot);
        assert_eq!(
            found.headers.get("x-padding").unwrap().as_bytes().len(),
            padding.len()
        );
        assert_eq!(found_bytes(&found), header_body.as_slice());
        assert_eq!(zone.stats().hot_bytes, weighted);
    }

    #[tokio::test]
    async fn hot_tier_one_mib_budget_evicts_lru_and_keeps_disk() {
        let dir = tempfile::tempdir().unwrap();
        let budget = 1024 * 1024;
        let zone = CacheZone::open(
            "one".to_string(),
            budget,
            dir.path().join("one"),
            Some(8 * 1024 * 1024),
            None,
            vec![1],
        );
        let a = large_body(budget as usize, 1);
        let b = large_body(budget as usize, 2);
        let c = large_body(budget as usize, 3);
        zone.store("a", &cached_payload(&a)).await;
        assert_eq!(zone.stats().hot_bytes, budget);
        zone.store("b", &cached_payload(&b)).await;
        let stats = zone.stats();
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, budget);
        assert_eq!(stats.hot_inserted, 2);
        assert_eq!(stats.hot_evicted, 1);
        assert_hot_accounting(&zone, budget);

        let b_hit = zone.lookup("b", true).await.expect("b остался в hot");
        assert_eq!(b_hit.source, FoundSource::Hot);
        assert_eq!(found_bytes(&b_hit), b.as_slice());
        let a_disk = zone.lookup("a", true).await.expect("a есть на диске");
        assert_eq!(a_disk.source, FoundSource::Disk);
        assert_eq!(found_bytes(&a_disk), a.as_slice());
        let stats = zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, budget);
        assert_eq!(stats.hot_inserted, 3);
        assert_eq!(stats.hot_evicted, 2);
        assert_hot_accounting(&zone, budget);
        let a_hot = zone.lookup("a", true).await.expect("a прогрет из диска");
        assert_eq!(a_hot.source, FoundSource::Hot);
        assert_eq!(found_bytes(&a_hot), a.as_slice());
        assert_eq!(zone.stats().hot_hits, 2);

        // Два 1-МиБ entry помещаются в 2-МиБ бюджет; обращение защищает
        // запись от вытеснения, а третий entry вытесняет LRU-жертву.
        let lru_budget = 2 * budget;
        let lru = CacheZone::open(
            "lru".to_string(),
            lru_budget,
            dir.path().join("lru"),
            Some(8 * 1024 * 1024),
            None,
            vec![1],
        );
        lru.store("a", &cached_payload(&a)).await;
        lru.store("b", &cached_payload(&b)).await;
        let hit = lru.lookup("a", true).await.expect("a защищена обращением");
        assert_eq!(hit.source, FoundSource::Hot);
        lru.store("c", &cached_payload(&c)).await;
        let stats = lru.stats();
        assert_eq!(stats.hot_entries, 2);
        assert_eq!(stats.hot_bytes, lru_budget);
        assert_eq!(stats.hot_inserted, 3);
        assert_eq!(stats.hot_evicted, 1);
        assert_hot_accounting(&lru, lru_budget);
        let a_hit = lru.lookup("a", true).await.expect("a не вытеснена");
        assert_eq!(a_hit.source, FoundSource::Hot);
        assert_eq!(found_bytes(&a_hit), a.as_slice());
        let c_hit = lru.lookup("c", true).await.expect("c в hot");
        assert_eq!(c_hit.source, FoundSource::Hot);
        assert_eq!(found_bytes(&c_hit), c.as_slice());
        let b_disk = lru.lookup("b", true).await.expect("b вытеснена на диск");
        assert_eq!(b_disk.source, FoundSource::Disk);
        assert_eq!(found_bytes(&b_disk), b.as_slice());
        assert_eq!(lru.stats().hot_hits, 3);
        assert_eq!(lru.stats().disk_hits, 1);
        assert_hot_accounting(&lru, lru_budget);
    }

    #[tokio::test]
    async fn hot_tier_inactive_expiry_then_disk_hit_or_removal() {
        let dir = tempfile::tempdir().unwrap();
        let zone = CacheZone::open(
            "one".to_string(),
            1024 * 1024,
            dir.path().join("cache"),
            Some(8 * 1024 * 1024),
            Some(Duration::from_millis(400)),
            vec![1],
        );
        let expired_body = large_body(4096, 5);
        let touched_body = large_body(4096, 6);
        zone.store("expired", &cached_payload(&expired_body)).await;
        zone.store("touched", &cached_payload(&touched_body)).await;
        assert_eq!(zone.stats().hot_entries, 2);
        assert_eq!(
            zone.stats().hot_bytes,
            (expired_body.len() + touched_body.len()) as u64
        );
        assert_hot_accounting(&zone, 1024 * 1024);

        tokio::time::sleep(Duration::from_millis(250)).await;
        let touched_path = zone.file_path(&cache_hash("touched")).unwrap();
        touch(&touched_path).await.unwrap();
        tokio::time::sleep(Duration::from_millis(250)).await;
        let expired_path = zone.file_path(&cache_hash("expired")).unwrap();

        assert!(
            zone.lookup("expired", true).await.is_none(),
            "истёкшая hot-запись и её диск не должны отдаваться"
        );
        let stats = zone.stats();
        assert_eq!(stats.hot_expired, 1);
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, touched_body.len() as u64);
        assert_eq!(stats.disk_hits, 0);
        assert!(
            !expired_path.exists(),
            "истёкший disk entry должен быть удалён"
        );
        assert_hot_accounting(&zone, 1024 * 1024);

        let from_disk = zone
            .lookup("touched", true)
            .await
            .expect("после hot-expiry должен быть disk-hit");
        assert_eq!(from_disk.source, FoundSource::Disk);
        assert_eq!(found_bytes(&from_disk), touched_body.as_slice());
        let stats = zone.stats();
        assert_eq!(stats.hot_expired, 2);
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, touched_body.len() as u64);
        assert_hot_accounting(&zone, 1024 * 1024);

        tokio::fs::remove_file(&touched_path).await.unwrap();
        let hot_again = zone
            .lookup("touched", true)
            .await
            .expect("disk-hit снова прогрел hot");
        assert_eq!(hot_again.source, FoundSource::Hot);
        assert_eq!(found_bytes(&hot_again), touched_body.as_slice());
        let stats = zone.stats();
        assert_eq!(stats.hot_expired, 2);
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_hits, 1);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn hot_tier_concurrent_budget_pressure_keeps_accounting() {
        let dir = tempfile::tempdir().unwrap();
        let budget = 256 * 1024u64;
        let zone = CacheZone::open(
            "one".to_string(),
            budget,
            dir.path().join("cache"),
            Some(4 * 1024 * 1024),
            None,
            vec![1, 1],
        );
        let body_len = 128 * 1024usize;
        let bodies: Vec<Vec<u8>> = (0..4)
            .map(|index| large_body(body_len, 40 + index as u8))
            .collect();
        assert_eq!(
            (bodies.iter().map(Vec::len).sum::<usize>()) as u64,
            2 * budget
        );
        for (index, body) in bodies.iter().enumerate() {
            zone.store(&format!("k{index}"), &cached_payload(body))
                .await;
        }
        assert_eq!(zone.stats().hot_bytes, budget);
        assert_hot_accounting(&zone, budget);

        let mut tasks = Vec::new();
        for reader in 0..4 {
            let zone = Arc::clone(&zone);
            let bodies = bodies.clone();
            tasks.push(tokio::spawn(async move {
                for round in 0..8 {
                    for offset in 0..4 {
                        let index = (reader + round + offset) % 4;
                        let key = format!("k{index}");
                        // Во время rename/commit конкурентного store ключ может
                        // отсутствовать; если lookup вернул запись, она обязана
                        // быть целой и принадлежать своему ключу.
                        if let Some(found) = zone.lookup(&key, true).await {
                            assert_eq!(found_bytes(&found), bodies[index].as_slice(), "{key}");
                        }
                        assert_hot_accounting(&zone, 256 * 1024);
                    }
                }
            }));
        }
        for writer in 0..2 {
            let zone = Arc::clone(&zone);
            let bodies = bodies.clone();
            tasks.push(tokio::spawn(async move {
                for _ in 0..6 {
                    for index in (writer..4).step_by(2) {
                        let key = format!("k{index}");
                        zone.store(&key, &cached_payload(&bodies[index])).await;
                        assert_hot_accounting(&zone, 256 * 1024);
                    }
                }
            }));
        }
        tokio::time::timeout(Duration::from_secs(10), async {
            for task in tasks {
                task.await.unwrap();
            }
        })
        .await
        .expect("hot-tier stress завис");

        for (index, body) in bodies.iter().enumerate() {
            let key = format!("k{index}");
            let found = zone.lookup(&key, true).await.expect("финальный lookup");
            assert_eq!(found_bytes(&found), body.as_slice(), "{key}");
        }
        let stats = zone.stats();
        assert_eq!(stats.hot_budget, budget);
        assert!(stats.hot_bytes <= budget);
        assert_eq!(stats.hot_bytes, 2 * body_len as u64);
        assert_eq!(stats.hot_entries, 2);
        assert_hot_accounting(&zone, budget);
        assert_eq!(lock(&zone.state).pending, 0);
    }

    #[tokio::test]
    async fn streaming_store_large_miss_commits_complete_entry_without_hot() {
        let size = 2 * 1024 * 1024 + 123;
        let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        response.extend_from_slice(&body);
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        for _ in 0..2 {
            let response = ask(running.addr, &get_close("/large")).await;
            let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
            let head = &response[..split];
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            assert!(
                head.to_ascii_lowercase()
                    .contains(&format!("content-length: {size}")),
                "{head}"
            );
            assert_eq!(response.len() - split - 4, size);
            assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
        let stats = zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_hits, 0);
        assert_eq!(stats.hot_entries, 0);
        assert_eq!(stats.hot_inserted, 0);
        assert_eq!(stats.hot_bytes, 0);
        let (path, total) = {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.entries.len(), 1);
            (state.entries.keys().next().unwrap().clone(), state.total)
        };
        let cache_dir = dir.path().join("cache");
        let files = files_under(&cache_dir);
        assert_eq!(files.len(), 1);
        assert_hash_files(&cache_dir);
        let meta = tokio::fs::metadata(&path).await.unwrap();
        assert_eq!(total, meta.len());
        assert!(total > size as u64);
        let file = tokio::fs::File::open(&path).await.unwrap();
        let file_len = file.metadata().await.unwrap().len();
        let mut reader = BufReader::new(file);
        let entry = read_entry_header(&mut reader).await.expect("entry header");
        assert_eq!(file_len - entry.body_offset, size as u64);
        assert_eq!(
            declared_content_length(&entry.headers),
            Some(Some(size as u64))
        );
        let mut cached = vec![0u8; size];
        reader.read_exact(&mut cached).await.unwrap();
        assert_eq!(cached, body);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_store_client_abort_cleans_tmp_and_reservation() {
        let size = 2 * 1024 * 1024;
        let header =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        let mock = Mock::run(move |mut socket, hits| {
            let header = header.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    if socket.write_all(&header).await.is_err() {
                        return;
                    }
                    let chunk = vec![b'z'; 16 * 1024];
                    let mut sent = 0;
                    while sent < size {
                        let take = (size - sent).min(chunk.len());
                        if socket.write_all(&chunk[..take]).await.is_err() {
                            break;
                        }
                        sent += take;
                        sleep(Duration::from_millis(1)).await;
                    }
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(get_close("/abort").as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 1024];
        timeout(Duration::from_secs(3), async {
            loop {
                if head.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
                let n = client.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("заголовки ответа не пришли");
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        let cache_dir = dir.path().join("cache");
        let started = timeout(Duration::from_secs(3), async {
            loop {
                let pending = lock(&zone.state).pending;
                let has_tmp = files_under(&cache_dir).iter().any(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".tmp"))
                });
                if pending > 0 || has_tmp {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(started.is_ok(), "потоковая запись не началась");
        drop(client);
        let cleaned = timeout(Duration::from_secs(5), async {
            loop {
                let clean = {
                    let state = lock(&zone.state);
                    state.pending == 0 && state.total == 0 && state.entries.is_empty()
                };
                if clean && files_under(&cache_dir).is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            cleaned.is_ok(),
            "tmp/pending не очищены после обрыва клиента"
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_store_truncated_upstream_does_not_commit() {
        let size = 2 * 1024 * 1024;
        let partial = vec![b'q'; 128 * 1024];
        let header =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        let mock = Mock::run(move |mut socket, hits| {
            let header = header.clone();
            let partial = partial.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&header).await;
                    let _ = socket.write_all(&partial).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let response = ask(running.addr, &get_close("/truncated")).await;
        assert!(
            response.contains("200"),
            "{}",
            &response[..response.len().min(200)]
        );
        let cache_dir = dir.path().join("cache");
        let cleaned = timeout(Duration::from_secs(5), async {
            loop {
                let clean = {
                    let state = lock(&zone.state);
                    state.pending == 0 && state.total == 0 && state.entries.is_empty()
                };
                if clean && files_under(&cache_dir).is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(cleaned.is_ok(), "усечённый upstream оставил tmp или учёт");
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_store_over_max_size_is_not_cached() {
        let size = 4096;
        let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        let mut response =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        response.extend_from_slice(&body);
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1 max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        for _ in 0..2 {
            let response = ask(running.addr, &get_close("/over")).await;
            let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
            assert!(response[..split].starts_with("HTTP/1.1 200"));
            assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 2, "ответ больше max_size не должен кэшироваться");
        assert_eq!(zone.stats().hot_entries, 0);
        {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.total, 0);
            assert!(state.entries.is_empty());
        }
        assert!(files_under(&dir.path().join("cache")).is_empty());
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streaming_store_concurrent_same_key_never_corrupts_entry() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            2 * 1024 * 1024,
            root.clone(),
            Some(16 * 1024 * 1024),
            None,
            vec![1],
        );
        let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
        let variants: Vec<Bytes> = (0..4)
            .map(|seed| Bytes::from(large_body(size, seed)))
            .collect();
        let mut tasks = Vec::new();
        for _round in 0..2 {
            for body in &variants {
                let zone = Arc::clone(&zone);
                let body = body.clone();
                tasks.push(tokio::spawn(async move {
                    stream_store_direct(&zone, "shared", body, 64 * 1024).await;
                }));
            }
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(zone.stats().hot_entries, 0);
        let bytes = disk_entry_body(&zone, "shared").await;
        assert_eq!(bytes.len(), size);
        assert!(
            variants.iter().any(|body| &body[..] == bytes.as_slice()),
            "частичная или смешанная запись"
        );
        {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.entries.len(), 1);
            assert_eq!(
                state.total,
                state.entries.values().map(|file| file.len).sum::<u64>()
            );
        }
        assert_hash_files(&root);
        let found = zone.lookup("shared", true).await.expect("streaming hit");
        assert!(matches!(found.body, FoundBody::File(_)));
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert!(variants.iter().any(|body| body[..] == got[..]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streaming_store_concurrent_different_keys_respect_max_size() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let max = 4 * 1024 * 1024;
        let zone = CacheZone::open(
            "one".to_string(),
            2 * 1024 * 1024,
            root.clone(),
            Some(max),
            None,
            vec![1, 1],
        );
        let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
        let entries: Vec<(String, Bytes)> = (0..6u8)
            .map(|seed| {
                (
                    format!("key-{seed}"),
                    Bytes::from(large_body(size, 80 + seed)),
                )
            })
            .collect();
        let mut tasks = Vec::new();
        for (key, body) in &entries {
            let zone = Arc::clone(&zone);
            let key = key.clone();
            let body = body.clone();
            tasks.push(tokio::spawn(async move {
                stream_store_direct(&zone, &key, body, 64 * 1024).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let files = files_under(&root);
        assert_hash_files(&root);
        let on_disk: u64 = files
            .iter()
            .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
            .sum();
        assert!(on_disk <= max, "кэш вырос до {on_disk}");
        {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.entries.len(), files.len());
            assert_eq!(state.total, on_disk);
            assert!(state.total <= max);
        }
        assert_eq!(zone.stats().hot_entries, 0);
        for (key, body) in &entries {
            let path = zone.file_path(&cache_hash(key)).unwrap();
            if tokio::fs::metadata(&path).await.is_ok() {
                let got = disk_entry_body(&zone, key).await;
                assert_eq!(got.len(), size);
                assert_eq!(got.as_slice(), &body[..]);
            }
        }
    }

    #[tokio::test]
    async fn streaming_chunked_large_miss_caches_with_rewritten_content_length() {
        let size = 2 * 1024 * 1024 + 123;
        let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        let response = chunked_response(&body, 16 * 1024);
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        for pass in 0..2 {
            let response = ask(running.addr, &get_close("/chunked")).await;
            let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
            let head = &response[..split];
            assert!(head.starts_with("HTTP/1.1 200"), "{head}");
            if pass == 1 {
                assert!(
                    head.to_ascii_lowercase()
                        .contains(&format!("content-length: {size}")),
                    "{head}"
                );
            }
            assert_eq!(response.len() - split - 4, size);
            assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1, "второй запрос должен был обслужить кэш");
        let stats = zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_hits, 0);
        assert_eq!(stats.hot_entries, 0);
        assert_eq!(stats.hot_inserted, 0);
        assert_eq!(stats.hot_bytes, 0);
        let (path, total) = {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.entries.len(), 1);
            (state.entries.keys().next().unwrap().clone(), state.total)
        };
        let cache_dir = dir.path().join("cache");
        let files = files_under(&cache_dir);
        assert_eq!(files.len(), 1);
        assert_hash_files(&cache_dir);
        let meta = tokio::fs::metadata(&path).await.unwrap();
        assert_eq!(total, meta.len());
        let file = tokio::fs::File::open(&path).await.unwrap();
        let file_len = file.metadata().await.unwrap().len();
        let mut reader = BufReader::new(file);
        let entry = read_entry_header(&mut reader).await.expect("entry header");
        assert_eq!(file_len - entry.body_offset, size as u64);
        assert_eq!(
            declared_content_length(&entry.headers),
            Some(Some(size as u64))
        );
        let mut cached = vec![0u8; size];
        reader.read_exact(&mut cached).await.unwrap();
        assert_eq!(cached, body);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_chunked_small_is_cached_on_disk_then_warms_hot() {
        let size = 4096;
        let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        let response = chunked_response(&body, 512);
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:1m max_size=1m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        for pass in 0..3 {
            let response = ask(running.addr, &get_close("/small-chunked")).await;
            let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
            assert!(response[..split].starts_with("HTTP/1.1 200"));
            if pass > 0 {
                assert!(
                    response[..split]
                        .to_ascii_lowercase()
                        .contains(&format!("content-length: {size}")),
                    "{}",
                    &response[..split]
                );
            }
            assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1);
        let stats = zone.stats();
        assert_eq!(stats.disk_hits, 1);
        assert_eq!(stats.hot_hits, 1);
        assert_eq!(stats.hot_inserted, 1);
        assert_eq!(stats.hot_entries, 1);
        assert_eq!(stats.hot_bytes, size as u64);
        assert_eq!(
            disk_entry_body_from_file(&dir.path().join("cache")).await,
            body
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_chunked_truncated_upstream_does_not_commit() {
        let partial = vec![b'q'; 128 * 1024];
        let mut response =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        response.extend_from_slice(format!("{:x}\r\n", partial.len()).as_bytes());
        response.extend_from_slice(&partial);
        response.extend_from_slice(b"\r\n");
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let _ = ask(running.addr, &get_close("/chunked-truncated")).await;
        let cache_dir = dir.path().join("cache");
        let cleaned = timeout(Duration::from_secs(5), async {
            loop {
                let clean = {
                    let state = lock(&zone.state);
                    state.pending == 0 && state.total == 0 && state.entries.is_empty()
                };
                if clean && files_under(&cache_dir).is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            cleaned.is_ok(),
            "усечённый chunked upstream оставил tmp или учёт"
        );
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 1);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_chunked_client_abort_cleans_tmp_and_reservation() {
        let header =
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n".to_vec();
        let mock = Mock::run(move |mut socket, hits| {
            let header = header.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    if socket.write_all(&header).await.is_err() {
                        return;
                    }
                    let chunk = vec![b'z'; 16 * 1024];
                    let total = 2 * 1024 * 1024;
                    let mut sent = 0;
                    while sent < total {
                        let take = (total - sent).min(chunk.len());
                        let prefix = format!("{:x}\r\n", take);
                        if socket.write_all(prefix.as_bytes()).await.is_err()
                            || socket.write_all(&chunk[..take]).await.is_err()
                            || socket.write_all(b"\r\n").await.is_err()
                        {
                            break;
                        }
                        sent += take;
                        sleep(Duration::from_millis(1)).await;
                    }
                    let _ = socket.write_all(b"0\r\n\r\n").await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=4m;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client
            .write_all(get_close("/chunked-abort").as_bytes())
            .await
            .unwrap();
        let mut head = Vec::new();
        let mut tmp = [0u8; 1024];
        timeout(Duration::from_secs(3), async {
            loop {
                if head.windows(4).any(|part| part == b"\r\n\r\n") {
                    break;
                }
                let n = client.read(&mut tmp).await.unwrap();
                if n == 0 {
                    break;
                }
                head.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .expect("заголовки ответа не пришли");
        assert!(
            String::from_utf8_lossy(&head).starts_with("HTTP/1.1 200"),
            "{}",
            String::from_utf8_lossy(&head)
        );
        let cache_dir = dir.path().join("cache");
        let started = timeout(Duration::from_secs(3), async {
            loop {
                let pending = lock(&zone.state).pending;
                let has_tmp = files_under(&cache_dir).iter().any(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| name.ends_with(".tmp"))
                });
                if pending > 0 || has_tmp {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(started.is_ok(), "потоковая chunked-запись не началась");
        drop(client);
        let cleaned = timeout(Duration::from_secs(5), async {
            loop {
                let clean = {
                    let state = lock(&zone.state);
                    state.pending == 0 && state.total == 0 && state.entries.is_empty()
                };
                if clean && files_under(&cache_dir).is_empty() {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(
            cleaned.is_ok(),
            "tmp/pending не очищены после обрыва chunked-клиента"
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn streaming_chunked_over_max_size_passes_through_without_cache() {
        let size = 64 * 1024;
        let body: Vec<u8> = (0..size).map(|index| b'a' + (index % 26) as u8).collect();
        let response = chunked_response(&body, 16 * 1024);
        let mock = Mock::run(move |mut socket, hits| {
            let response = response.clone();
            async move {
                if let Some((head, _)) = read_message(&mut socket).await {
                    hits.lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .push(head);
                    let _ = socket.write_all(&response).await;
                }
            }
        })
        .await;
        let (dir, cache) = cache_root("cache");
        let (running, zone) = boot_with_cache(&format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nproxy_cache_path {cache} keys_zone=one:2m max_size=3000;\nserver {{\nlisten 127.0.0.1:0;\nlocation / {{\nproxy_cache one;\nproxy_pass http://{};\n}}\n}}\n}}\n",
            mock.addr
        ))
        .await;
        let cache_dir = dir.path().join("cache");
        for _ in 0..2 {
            let response = ask(running.addr, &get_close("/chunked-over")).await;
            let split = response.find("\r\n\r\n").expect("нет заголовков ответа");
            assert!(response[..split].starts_with("HTTP/1.1 200"));
            assert_eq!(&response.as_bytes()[split + 4..], body.as_slice());
            let cleaned = timeout(Duration::from_secs(5), async {
                loop {
                    let clean = {
                        let state = lock(&zone.state);
                        state.pending == 0 && state.total == 0 && state.entries.is_empty()
                    };
                    if clean && files_under(&cache_dir).is_empty() {
                        break;
                    }
                    sleep(Duration::from_millis(10)).await;
                }
            })
            .await;
            assert!(cleaned.is_ok(), "chunked > max_size оставил tmp или учёт");
        }
        let hits = mock
            .hits
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .len();
        assert_eq!(hits, 2, "chunked больше max_size не должен кэшироваться");
        assert_eq!(zone.stats().hot_entries, 0);
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streaming_chunked_concurrent_same_key_never_corrupts_entry() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let zone = CacheZone::open(
            "one".to_string(),
            2 * 1024 * 1024,
            root.clone(),
            Some(16 * 1024 * 1024),
            None,
            vec![1],
        );
        let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
        let variants: Vec<Bytes> = (0..4)
            .map(|seed| Bytes::from(large_body(size, seed)))
            .collect();
        let mut tasks = Vec::new();
        for _round in 0..2 {
            for body in &variants {
                let zone = Arc::clone(&zone);
                let body = body.clone();
                tasks.push(tokio::spawn(async move {
                    stream_store_direct_unknown(&zone, "shared", body, 64 * 1024).await;
                }));
            }
        }
        for task in tasks {
            task.await.unwrap();
        }
        assert_eq!(zone.stats().hot_entries, 0);
        let bytes = disk_entry_body(&zone, "shared").await;
        assert_eq!(bytes.len(), size);
        assert!(
            variants.iter().any(|body| &body[..] == bytes.as_slice()),
            "частичная или смешанная chunked-запись"
        );
        {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.entries.len(), 1);
            assert_eq!(
                state.total,
                state.entries.values().map(|file| file.len).sum::<u64>()
            );
        }
        assert_hash_files(&root);
        let found = zone.lookup("shared", true).await.expect("streaming hit");
        assert!(matches!(found.body, FoundBody::File(_)));
        let got = response_from_cache(found, &Method::GET)
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert!(variants.iter().any(|body| body[..] == got[..]));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn streaming_chunked_concurrent_different_keys_respect_max_size() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("cache");
        let max = 4 * 1024 * 1024;
        let zone = CacheZone::open(
            "one".to_string(),
            2 * 1024 * 1024,
            root.clone(),
            Some(max),
            None,
            vec![1, 1],
        );
        let size = CACHE_HOT_MAX_ENTRY as usize + 4096;
        let entries: Vec<(String, Bytes)> = (0..6u8)
            .map(|seed| {
                (
                    format!("key-{seed}"),
                    Bytes::from(large_body(size, 80 + seed)),
                )
            })
            .collect();
        let mut tasks = Vec::new();
        for (key, body) in &entries {
            let zone = Arc::clone(&zone);
            let key = key.clone();
            let body = body.clone();
            tasks.push(tokio::spawn(async move {
                stream_store_direct_unknown(&zone, &key, body, 64 * 1024).await;
            }));
        }
        for task in tasks {
            task.await.unwrap();
        }
        let clean_files = timeout(Duration::from_secs(5), async {
            loop {
                let files = files_under(&root);
                let clean = files.iter().all(|path| {
                    path.file_name()
                        .and_then(|name| name.to_str())
                        .is_some_and(|name| {
                            name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit())
                        })
                });
                if clean {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await;
        assert!(clean_files.is_ok(), "tmp-файлы не удалены после гонки");
        let files = files_under(&root);
        assert_hash_files(&root);
        let on_disk: u64 = files
            .iter()
            .map(|path| std::fs::metadata(path).map(|meta| meta.len()).unwrap_or(0))
            .sum();
        assert!(on_disk <= max, "кэш вырос до {on_disk}");
        {
            let state = lock(&zone.state);
            assert_eq!(state.pending, 0);
            assert_eq!(state.entries.len(), files.len());
            assert_eq!(state.total, on_disk);
            assert!(state.total <= max);
        }
        assert_eq!(zone.stats().hot_entries, 0);
        for (key, body) in &entries {
            let path = zone.file_path(&cache_hash(key)).unwrap();
            if tokio::fs::metadata(&path).await.is_ok() {
                let got = disk_entry_body(&zone, key).await;
                assert_eq!(got.len(), size);
                assert_eq!(got.as_slice(), &body[..]);
            }
        }
    }

    #[tokio::test]
    async fn proxy_phase_stats_record_success_and_reach_metrics_json() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let (running, proxy, config) =
            Running::boot_watched(&conf("", &format!("proxy_pass http://{};", mock.addr))).await;
        assert_eq!(proxy.progress_stats(), ProxyProgressSnapshot::default());
        let clone = proxy.clone();
        assert_eq!(clone.stats_identity(), proxy.stats_identity());
        let before: serde_json::Value = serde_json::from_str(&crate::metrics::snapshot_json(
            &crate::extra::Live::new(),
            &config,
        ))
        .unwrap();

        for _ in 0..2 {
            let response = ask(
                running.addr,
                "GET /stats HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(
                response.contains("200") && response.contains("ok"),
                "{response}"
            );
        }
        let stats = proxy.progress_stats();
        assert_eq!(stats, clone.progress_stats(), "клон делит счётчики");
        assert_eq!(stats.requests_total, 2, "{stats:?}");
        assert_eq!(stats.attempts_total, 2, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 2, "{stats:?}");
        assert_eq!(stats.connect_count, 2, "{stats:?}");
        assert_eq!(stats.headers_count, 2, "{stats:?}");
        assert!(stats.connect_micros_total > 0, "{stats:?}");
        assert!(stats.headers_micros_total > 0, "{stats:?}");

        let live = crate::extra::Live::new();
        let text = crate::metrics::snapshot_json(&live, &config);
        assert!(!text.contains("127.0.0.1"), "{text}");
        let value: serde_json::Value = serde_json::from_str(&text).unwrap();
        let proxies = value["proxy_upstreams"].as_array().unwrap();
        assert_eq!(proxies.len(), 1, "{value}");
        let fields = [
            ("requests_total", stats.requests_total),
            ("attempts_total", stats.attempts_total),
            ("retries_total", stats.retries_total),
            ("connect_failures", stats.connect_failures),
            ("connect_timeouts", stats.connect_timeouts),
            ("send_failures", stats.send_failures),
            ("send_timeouts", stats.send_timeouts),
            ("responses_total", stats.responses_total),
            ("connect_micros_total", stats.connect_micros_total),
            ("connect_count", stats.connect_count),
            ("headers_micros_total", stats.headers_micros_total),
            ("headers_count", stats.headers_count),
        ];
        assert_eq!(proxies[0].as_object().unwrap().len(), fields.len());
        for (field, expected) in fields {
            assert_eq!(
                proxies[0][field].as_u64(),
                Some(expected),
                "{field}: {value}"
            );
        }

        // Гистограммы фаз апстрима наполняются теми же реальными запросами.
        let histogram_count = |value: &serde_json::Value, name: &str| {
            value["histograms"][name]["count"].as_u64().unwrap()
        };
        for (name, minimum) in [
            ("proxy_connect_duration_ms", 2),
            ("proxy_headers_duration_ms", 2),
            ("proxy_body_duration_ms", 2),
        ] {
            assert!(
                histogram_count(&value, name) >= histogram_count(&before, name) + minimum,
                "{name}: before={before}, after={value}"
            );
        }
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn proxy_phase_stats_record_connect_failure_and_real_retry() {
        let live = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let (running, proxy, _config) = Running::boot_watched(&conf(
            // Порт 0 на loopback даёт немедленную ошибку connect (не таймаут).
            &format!("upstream u {{ server 127.0.0.1:0; server {}; }}", live.addr),
            "proxy_pass http://u;",
        ))
        .await;
        let response = ask(
            running.addr,
            "GET /retry HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            response.contains("200") && response.contains("ok"),
            "{response}"
        );
        let stats = proxy.progress_stats();
        assert_eq!(stats.requests_total, 1, "{stats:?}");
        assert_eq!(stats.attempts_total, 2, "{stats:?}");
        assert_eq!(stats.retries_total, 1, "{stats:?}");
        assert_eq!(stats.connect_failures, 1, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 1, "{stats:?}");
        assert_eq!(stats.connect_count, 2, "{stats:?}");
        assert_eq!(stats.headers_count, 1, "{stats:?}");
        running.stop().await;
        live.stop().await;
    }

    #[tokio::test]
    async fn proxy_phase_stats_record_send_timeout_before_headers() {
        let mock = Mock::run(|mut socket, _hits| async move {
            let mut tmp = [0u8; 1024];
            let _ = socket.read(&mut tmp).await;
            sleep(Duration::from_secs(30)).await;
        })
        .await;
        let (running, proxy, _config) = Running::boot_watched(&conf_timeouts(
            "2s",
            "1s",
            "2s",
            &format!("proxy_pass http://{};", mock.addr),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET /stall HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let stats = proxy.progress_stats();
        assert_eq!(stats.requests_total, 1, "{stats:?}");
        assert_eq!(stats.attempts_total, 1, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 0, "{stats:?}");
        assert_eq!(stats.connect_count, 1, "{stats:?}");
        assert_eq!(stats.send_timeouts, 1, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 0, "{stats:?}");
        assert_eq!(stats.headers_count, 0, "{stats:?}");
        assert_eq!(stats.headers_micros_total, 0, "{stats:?}");
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn proxy_phase_stats_record_connect_timeout() {
        // Заполняем backlog и не принимаем соединения: следующий TCP connect
        // к этому адресу висит до proxy_connect_timeout. Ёмкость backlog'а
        // платформозависима (Linux при listen(1) обычно принимает на один
        // установленный connect больше, чем Windows), поэтому заполняем его
        // адаптивно до первого connect, который не завершился за 250 мс.
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let listener = socket.listen(1).unwrap();
        let addr = listener.local_addr().unwrap();
        let mut fillers = Vec::new();
        let mut saturated = false;
        for _ in 0..32 {
            match tokio::time::timeout(Duration::from_millis(250), TcpStream::connect(addr)).await {
                Ok(Ok(stream)) => fillers.push(stream),
                Ok(Err(error)) => panic!("заполнение backlog: {error}"),
                Err(_) => {
                    saturated = true;
                    break;
                }
            }
        }
        assert!(saturated, "backlog не заполнился за 32 соединения");
        let (running, proxy, _config) = Running::boot_watched(&conf_timeouts(
            "1s",
            "2s",
            "2s",
            &format!("proxy_pass http://{addr};"),
        ))
        .await;
        let response = ask(
            running.addr,
            "GET /timeout HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(response.contains("504"), "{response}");
        let stats = proxy.progress_stats();
        assert_eq!(stats.requests_total, 1, "{stats:?}");
        assert_eq!(stats.attempts_total, 1, "{stats:?}");
        assert_eq!(stats.retries_total, 0, "{stats:?}");
        assert_eq!(stats.connect_timeouts, 1, "{stats:?}");
        assert_eq!(stats.connect_failures, 0, "{stats:?}");
        assert_eq!(stats.connect_count, 1, "{stats:?}");
        assert_eq!(stats.send_timeouts, 0, "{stats:?}");
        assert_eq!(stats.send_failures, 0, "{stats:?}");
        assert_eq!(stats.responses_total, 0, "{stats:?}");
        assert_eq!(stats.headers_count, 0, "{stats:?}");
        running.stop().await;
        drop(listener);
        drop(fillers);
    }

    fn trace_hex(bytes: &[u8]) -> String {
        bytes.iter().map(|byte| format!("{byte:02x}")).collect()
    }

    fn trace_spans(capture: &trace::Capture) -> Vec<trace::SpanData> {
        lock(capture)
            .iter()
            .flat_map(|batch| batch.spans.iter().cloned())
            .collect()
    }

    fn trace_str<'a>(span: &'a trace::SpanData, key: &str) -> Option<&'a str> {
        span.attributes.iter().find_map(|attribute| {
            (attribute.key == key).then_some(match &attribute.value {
                trace::AttributeValue::Str(value) => value.as_str(),
                _ => "",
            })
        })
    }

    fn trace_int(span: &trace::SpanData, key: &str) -> Option<i64> {
        span.attributes.iter().find_map(|attribute| {
            (attribute.key == key).then_some(match &attribute.value {
                trace::AttributeValue::Int(value) => *value,
                _ => i64::MIN,
            })
        })
    }

    fn trace_bool(span: &trace::SpanData, key: &str) -> Option<bool> {
        span.attributes.iter().find_map(|attribute| {
            (attribute.key == key).then_some(match &attribute.value {
                trace::AttributeValue::Bool(value) => *value,
                _ => false,
            })
        })
    }

    fn direct_proxy(text: &str) -> (Proxy, LocationKind) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let location = &config.sites[0].locations[0];
        (
            location.proxy.clone().expect("proxy location"),
            location.kind.clone(),
        )
    }

    fn direct_ctx(cache_key: Option<&str>) -> Ctx {
        Ctx {
            peer: "127.0.0.1:40000".parse().unwrap(),
            max_body: 1024 * 1024,
            max_header: 64 * 1024,
            cache_key: cache_key.map(str::to_string),
            mirror_hop: false,
            slice: 0,
        }
    }

    fn direct_headers(traceparent: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(header::HOST, HeaderValue::from_static("test.invalid"));
        if let Some(value) = traceparent {
            headers.insert(
                HeaderName::from_static("traceparent"),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        headers
    }

    #[tokio::test]
    async fn trace_cache_lookup_sources_and_sizes() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let (mut proxy, _kind) = direct_proxy(&conf(
            &format!(
                "proxy_cache_path {} keys_zone=tracezone:8k;",
                cache_root.display()
            ),
            "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://127.0.0.1:1;",
        ));
        let zone = CacheZone::open(
            "trace-zone".to_string(),
            8 * 1024,
            cache_root,
            Some(1024 * 1024),
            None,
            vec![2, 2],
        );
        proxy.cache = Some(Arc::clone(&zone));

        zone.store("disk", &cached_payload(b"diskbody")).await;
        let disk_path = zone.file_path(&cache_hash("disk")).unwrap();
        {
            let mut state = lock(&zone.state);
            state.remove_hot(&disk_path);
        }
        zone.store("hot", &cached_payload(b"hotbody")).await;
        zone.store("stale", &cached_payload_with(200, 0, b"stalebody"))
            .await;
        let large = large_body(100 * 1024, 9);
        zone.store("large", &cached_payload(&large)).await;

        let (root, capture) = trace::build_test_root("http.request", 101, None, true, 1_000, 64);
        trace::in_context(root.context(), async {
            assert!(lookup_cache(
                &proxy,
                &direct_ctx(Some("secret-cache-key")),
                &Method::GET,
                true
            )
            .await
            .is_none());
            assert!(
                lookup_cache(&proxy, &direct_ctx(Some("missing")), &Method::GET, false)
                    .await
                    .is_none()
            );
            let disk = lookup_cache(&proxy, &direct_ctx(Some("disk")), &Method::GET, false)
                .await
                .expect("cold disk hit");
            assert_eq!(disk.source, FoundSource::Disk);
            assert_eq!(found_bytes(&disk), b"diskbody");
            let hot = lookup_cache(&proxy, &direct_ctx(Some("hot")), &Method::GET, false)
                .await
                .expect("hot hit");
            assert_eq!(hot.source, FoundSource::Hot);
            let head = lookup_cache(&proxy, &direct_ctx(Some("hot")), &Method::HEAD, false)
                .await
                .expect("HEAD hot hit");
            assert!(found_bytes(&head).is_empty());
            assert_eq!(head.body_len, 7);
            let stale = lookup_cache(&proxy, &direct_ctx(Some("stale")), &Method::GET, false)
                .await
                .expect("stale hit");
            assert!(!stale.fresh);
            let large_found = lookup_cache(&proxy, &direct_ctx(Some("large")), &Method::GET, false)
                .await
                .expect("large disk hit");
            assert!(matches!(large_found.body, FoundBody::File(_)));
        })
        .await;
        root.finish();

        let spans = trace_spans(&capture);
        let lookups: Vec<_> = spans
            .iter()
            .filter(|span| span.name == "cache.lookup")
            .collect();
        let outcomes: Vec<_> = lookups.iter().map(|span| span.outcome).collect();
        assert_eq!(
            outcomes,
            vec!["bypass", "miss", "hit_disk", "hit_hot", "hit_hot", "stale", "hit_disk"]
        );
        let lengths = [
            None,
            None,
            Some(8),
            Some(7),
            Some(7),
            Some(9),
            Some(large.len() as i64),
        ];
        for (span, expected_len) in lookups.iter().zip(lengths) {
            assert_eq!(trace_str(span, "cache_zone"), Some("trace-zone"));
            assert_eq!(trace_int(span, "body_len"), expected_len);
            assert_eq!(span.kind, trace::SpanKind::Internal);
        }
        assert_eq!(trace_bool(lookups[0], "body_len"), None);
        assert!(!format!("{lookups:?}").contains("secret-cache-key"));
    }

    #[tokio::test]
    async fn trace_cache_store_buffered_late_and_across_roots() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
        let (proxy, kind) = direct_proxy(&conf(
            &format!(
                "proxy_cache_path {} keys_zone=tracezone:8k;",
                cache_root.display()
            ),
            &format!(
                "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
                mock.addr
            ),
        ));

        let (root, capture) = trace::build_test_root("http.request", 201, None, true, 1_000, 64);
        let root_context = root.context();
        let response = trace::in_context(
            root_context.clone(),
            forward_empty(
                Method::GET,
                "/first?token=SECRET_QUERY_CANARY",
                direct_headers(None),
                &kind,
                &proxy,
                direct_ctx(Some("secret-store-key")),
                "/first",
            ),
        )
        .await;
        root.finish();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"hello");

        let spans = trace_spans(&capture);
        let stores: Vec<_> = spans
            .iter()
            .filter(|span| span.name == "cache.store")
            .collect();
        assert_eq!(stores.len(), 1, "{spans:?}");
        let store = stores[0];
        assert_eq!(store.trace_id, root_context.trace_id);
        assert_eq!(store.parent_span_id, Some(root_context.span_id));
        assert_eq!(store.outcome, "complete");
        assert_eq!(trace_bool(store, "streamed"), Some(false));
        assert_eq!(trace_int(store, "body_len"), Some(5));
        assert_eq!(trace_str(store, "cache_zone"), Some("tracezone"));
        let rendered = format!("{spans:?}");
        for secret in ["SECRET_QUERY_CANARY", "secret-store-key"] {
            assert!(!rendered.contains(secret), "{secret}: {rendered}");
        }
        let attempts: Vec<_> = spans
            .iter()
            .filter(|span| span.name == "upstream.proxy.attempt")
            .collect();
        assert_eq!(attempts.len(), 1);
        assert_eq!(attempts[0].outcome, "complete");

        let (root2, capture2) = trace::build_test_root("http.request", 202, None, true, 1_000, 64);
        let root2_context = root2.context();
        let response2 = trace::in_context(
            root2_context.clone(),
            forward_empty(
                Method::GET,
                "/second",
                direct_headers(None),
                &kind,
                &proxy,
                direct_ctx(Some("second-store-key")),
                "/second",
            ),
        )
        .await;
        root2.finish();
        let body2 = response2.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body2[..], b"hello");
        let spans2 = trace_spans(&capture2);
        let store2 = spans2
            .iter()
            .find(|span| span.name == "cache.store")
            .expect("second cache.store");
        assert_eq!(store2.outcome, "complete");
        assert_eq!(store2.trace_id, root2_context.trace_id);
        assert_eq!(store2.parent_span_id, Some(root2_context.span_id));
        assert_ne!(store2.trace_id, store.trace_id);
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_cache_stream_store_completes_and_reports_streamed() {
        let dir = tempfile::tempdir().unwrap();
        let cache_root = dir.path().join("cache");
        let body = large_body(12_000, 7);
        let mut wire = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        wire.extend_from_slice(&body);
        let wire: &'static [u8] = Box::leak(wire.into_boxed_slice());
        let mock = Mock::serve(wire, false).await;
        let (proxy, kind) = direct_proxy(&conf(
            &format!(
                "proxy_cache_path {} keys_zone=tracezone:8k;",
                cache_root.display()
            ),
            &format!(
                "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
                mock.addr
            ),
        ));
        let (root, capture) = trace::build_test_root("http.request", 203, None, true, 1_000, 64);
        let root_context = root.context();
        let response = trace::in_context(
            root_context.clone(),
            forward_empty(
                Method::GET,
                "/stream",
                direct_headers(None),
                &kind,
                &proxy,
                direct_ctx(Some("stream-key")),
                "/stream",
            ),
        )
        .await;
        let got = response.into_body().collect().await.unwrap().to_bytes();
        root.finish();
        assert_eq!(got.as_ref(), body.as_slice());
        let spans = trace_spans(&capture);
        let store = spans
            .iter()
            .find(|span| span.name == "cache.store")
            .expect("stream cache.store");
        assert_eq!(store.trace_id, root_context.trace_id);
        assert_eq!(store.parent_span_id, Some(root_context.span_id));
        assert_eq!(store.outcome, "complete");
        assert_eq!(trace_bool(store, "streamed"), Some(true));
        assert_eq!(trace_int(store, "body_len"), Some(body.len() as i64));
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_cache_store_io_error_and_early_abort() {
        let dir = tempfile::tempdir().unwrap();
        let blocked = dir.path().join("blocked");
        std::fs::write(&blocked, b"not a directory").unwrap();
        let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello", false).await;
        let placeholder_cache = dir.path().join("placeholder-cache");
        let (mut proxy, kind) = direct_proxy(&conf(
            &format!(
                "proxy_cache_path {} keys_zone=tracezone:8k;",
                placeholder_cache.display()
            ),
            &format!(
                "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
                mock.addr
            ),
        ));
        let bad_zone = CacheZone::open(
            "tracezone".to_string(),
            8 * 1024,
            blocked,
            Some(1024 * 1024),
            None,
            vec![2, 2],
        );
        proxy.cache = Some(Arc::clone(&bad_zone));
        let (root, capture) = trace::build_test_root("http.request", 204, None, true, 1_000, 64);
        let response = trace::in_context(
            root.context(),
            forward_empty(
                Method::GET,
                "/error",
                direct_headers(None),
                &kind,
                &proxy,
                direct_ctx(Some("error-key")),
                "/error",
            ),
        )
        .await;
        let _ = response.into_body().collect().await;
        root.finish();
        let spans = trace_spans(&capture);
        let store = spans
            .iter()
            .find(|span| span.name == "cache.store")
            .expect("error cache.store");
        assert_eq!(store.outcome, "error");
        assert_eq!(trace_str(store, "error.kind"), Some("io"));
        assert_eq!(trace_bool(store, "streamed"), Some(false));
        assert_eq!(trace_int(store, "body_len"), Some(5));

        let cache_root = dir.path().join("abort-cache");
        let (proxy_abort, kind_abort) = direct_proxy(&conf(
            &format!(
                "proxy_cache_path {} keys_zone=tracezone:8k;",
                cache_root.display()
            ),
            &format!(
                "proxy_cache tracezone;\nproxy_cache_valid 200 1m;\nproxy_pass http://{};",
                mock.addr
            ),
        ));
        let (root_abort, capture_abort) =
            trace::build_test_root("http.request", 205, None, true, 1_000, 64);
        let response = trace::in_context(
            root_abort.context(),
            forward_empty(
                Method::GET,
                "/abort",
                direct_headers(None),
                &kind_abort,
                &proxy_abort,
                direct_ctx(Some("abort-key")),
                "/abort",
            ),
        )
        .await;
        root_abort.finish();
        drop(response);
        let spans = trace_spans(&capture_abort);
        let store = spans
            .iter()
            .find(|span| span.name == "cache.store")
            .expect("aborted cache.store");
        assert_eq!(store.outcome, "aborted");
        assert_eq!(trace_bool(store, "streamed"), Some(false));
        assert_eq!(trace_int(store, "body_len"), Some(0));
        let attempt = spans
            .iter()
            .find(|span| span.name == "upstream.proxy.attempt")
            .expect("aborted attempt");
        assert_eq!(attempt.outcome, "aborted");
        let body = spans
            .iter()
            .find(|span| span.name == "upstream.response_body")
            .expect("aborted response_body");
        assert_eq!(body.outcome, "aborted");
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_upstream_attempt_reuse_hierarchy_and_propagation() {
        let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
        let (proxy, kind) = direct_proxy(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ));
        let old_traceparent = "00-11111111111111111111111111111111-2222222222222222-01";
        let (root, capture) = trace::build_test_root("http.request", 301, None, true, 1_000, 64);
        let root_context = root.context();
        trace::in_context(root_context.clone(), async {
            for path in ["/one", "/two"] {
                let response = forward_empty(
                    Method::GET,
                    path,
                    direct_headers(Some(old_traceparent)),
                    &kind,
                    &proxy,
                    direct_ctx(None),
                    path,
                )
                .await;
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(&body[..], b"ok");
            }
        })
        .await;
        root.finish();

        let spans = trace_spans(&capture);
        let mut attempts: Vec<_> = spans
            .iter()
            .filter(|span| span.name == "upstream.proxy.attempt")
            .collect();
        attempts.sort_by_key(|span| span.start_unix_nanos);
        assert_eq!(attempts.len(), 2, "{spans:?}");
        let peer = mock.addr.to_string();
        for (index, attempt) in attempts.iter().enumerate() {
            assert_eq!(attempt.kind, trace::SpanKind::Client);
            assert_eq!(attempt.parent_span_id, Some(root_context.span_id));
            assert_eq!(attempt.trace_id, root_context.trace_id);
            assert_eq!(attempt.outcome, "complete");
            assert_eq!(trace_int(attempt, "attempt"), Some(1));
            assert_eq!(trace_str(attempt, "upstream.peer"), Some(peer.as_str()));
            assert_eq!(trace_bool(attempt, "reused_connection"), Some(index == 1));
            let children: Vec<_> = spans
                .iter()
                .filter(|span| span.parent_span_id == Some(attempt.span_id))
                .collect();
            assert!(children
                .iter()
                .any(|span| span.name == "upstream.send_headers"));
            assert!(children
                .iter()
                .any(|span| span.name == "upstream.response_headers"));
            assert!(children
                .iter()
                .any(|span| span.name == "upstream.response_body"));
            let release = children
                .iter()
                .find(|span| span.name == "upstream.release_connection")
                .expect("release_connection");
            assert_eq!(release.outcome, "reused");
            assert_eq!(
                children
                    .iter()
                    .filter(|span| span.name == "upstream.connect")
                    .count(),
                if index == 0 { 1 } else { 0 }
            );
        }

        let (first, second) = {
            let hits = lock(&mock.hits);
            (hits[0].to_ascii_lowercase(), hits[1].to_ascii_lowercase())
        };
        let expected_first = format!(
            "traceparent: 00-{}-{}-{:02x}",
            trace_hex(&attempts[0].trace_id),
            trace_hex(&attempts[0].span_id),
            attempts[0].trace_flags
        );
        let expected_second = format!(
            "traceparent: 00-{}-{}-{:02x}",
            trace_hex(&attempts[1].trace_id),
            trace_hex(&attempts[1].span_id),
            attempts[1].trace_flags
        );
        assert_eq!(first.matches("traceparent:").count(), 1, "{first}");
        assert!(first.contains(&expected_first), "{first}");
        assert!(!first.contains(old_traceparent), "{first}");
        assert_eq!(second.matches("traceparent:").count(), 1, "{second}");
        assert!(second.contains(&expected_second), "{second}");
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_upstream_propagates_tracestate_and_baggage() {
        let mock = Mock::serve(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok", true).await;
        let (proxy, kind) = direct_proxy(&conf(
            &format!("upstream u {{ server {}; keepalive 2; }}", mock.addr),
            "proxy_http_version 1.1;\nproxy_pass http://u;",
        ));
        let state =
            trace::RemoteState::new(Some("rojo=1, congo=2"), Some("userId=alice%20smith;prop=1"));
        let (root, _capture) =
            trace::build_test_root_remote("http.request", 301, None, state, true, 1_000, 64);
        let root_ctx = root.context();
        trace::in_context(root_ctx, async {
            let mut headers = direct_headers(None);
            headers.insert(
                hyper::header::HeaderName::from_static("traceparent"),
                hyper::header::HeaderValue::from_static(
                    "00-11111111111111111111111111111111-2222222222222222-01",
                ),
            );
            headers.insert(
                hyper::header::HeaderName::from_static("tracestate"),
                hyper::header::HeaderValue::from_static("vendor=old"),
            );
            headers.insert(
                hyper::header::HeaderName::from_static("baggage"),
                hyper::header::HeaderValue::from_static("user=old%20value"),
            );
            let response = forward_empty(
                Method::GET,
                "/state",
                headers,
                &kind,
                &proxy,
                direct_ctx(None),
                "/state",
            )
            .await;
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"ok");
        })
        .await;
        root.finish();
        let head = {
            let hits = lock(&mock.hits);
            hits[0].to_ascii_lowercase()
        };
        assert_eq!(head.matches("traceparent:").count(), 1, "{head}");
        assert!(!head.contains("11111111111111111111111111111111"), "{head}");
        assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
        assert!(head.contains("tracestate: rojo=1,congo=2"), "{head}");
        assert!(!head.contains("vendor=old"), "{head}");
        assert_eq!(head.matches("baggage:").count(), 1, "{head}");
        assert!(
            head.contains("baggage: userid=alice%20smith;prop=1"),
            "{head}"
        );
        assert!(!head.contains("user=old%20value"), "{head}");

        // Без входящего состояния пользовательские tracestate/baggage не
        // перезаписываются: при None ничего не инжектируем.
        let (root, _capture) = trace::build_test_root("http.request", 302, None, true, 1_000, 64);
        let root_ctx = root.context();
        trace::in_context(root_ctx, async {
            let mut headers = direct_headers(None);
            headers.insert(
                hyper::header::HeaderName::from_static("tracestate"),
                hyper::header::HeaderValue::from_static("vendor=custom"),
            );
            headers.insert(
                hyper::header::HeaderName::from_static("baggage"),
                hyper::header::HeaderValue::from_static("user=custom"),
            );
            let response = forward_empty(
                Method::GET,
                "/nostate",
                headers,
                &kind,
                &proxy,
                direct_ctx(None),
                "/nostate",
            )
            .await;
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(&body[..], b"ok");
        })
        .await;
        root.finish();
        let head = {
            let hits = lock(&mock.hits);
            hits[1].to_ascii_lowercase()
        };
        assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
        assert!(head.contains("tracestate: vendor=custom"), "{head}");
        assert_eq!(head.matches("baggage:").count(), 1, "{head}");
        assert!(head.contains("baggage: user=custom"), "{head}");
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_disabled_does_not_inject_traceparent() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let (proxy, kind) = direct_proxy(&conf("", &format!("proxy_pass http://{};", mock.addr)));
        let old = "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01";
        let mut headers = direct_headers(Some(old));
        headers.insert(
            hyper::header::HeaderName::from_static("tracestate"),
            hyper::header::HeaderValue::from_static("vendor=old"),
        );
        headers.insert(
            hyper::header::HeaderName::from_static("baggage"),
            hyper::header::HeaderValue::from_static("user=old%20value"),
        );
        let response = forward_empty(
            Method::GET,
            "/disabled",
            headers,
            &kind,
            &proxy,
            direct_ctx(None),
            "/disabled",
        )
        .await;
        let body = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"ok");
        let head = {
            let hits = lock(&mock.hits);
            hits[0].to_ascii_lowercase()
        };
        assert_eq!(head.matches("traceparent:").count(), 1, "{head}");
        assert!(head.contains(&format!("traceparent: {old}")), "{head}");
        assert_eq!(head.matches("tracestate:").count(), 1, "{head}");
        assert!(head.contains("tracestate: vendor=old"), "{head}");
        assert_eq!(head.matches("baggage:").count(), 1, "{head}");
        assert!(head.contains("baggage: user=old%20value"), "{head}");
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_upstream_body_timeout_reports_error_kind() {
        let mock = Mock::run(|mut socket, hits| async move {
            if let Some((head, _)) = read_message(&mut socket).await {
                hits.lock()
                    .unwrap_or_else(|err| err.into_inner())
                    .push(head);
            }
            let _ = socket
                .write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\nConnection: close\r\n\r\n0123456789",
                )
                .await;
            let mut tmp = [0u8; 1];
            let _ = timeout(Duration::from_secs(2), socket.read(&mut tmp)).await;
        })
        .await;
        let (mut proxy, kind) = direct_proxy(&conf_timeouts(
            "2s",
            "2s",
            "2s",
            &format!("proxy_pass http://{};", mock.addr),
        ));
        proxy.read_timeout = Duration::from_millis(100);
        let (root, capture) = trace::build_test_root("http.request", 302, None, true, 1_000, 64);
        let response = trace::in_context(
            root.context(),
            forward_empty(
                Method::GET,
                "/body-timeout",
                direct_headers(None),
                &kind,
                &proxy,
                direct_ctx(None),
                "/body-timeout",
            ),
        )
        .await;
        assert!(response.into_body().collect().await.is_err());
        root.finish();
        let spans = trace_spans(&capture);
        let attempt = spans
            .iter()
            .find(|span| span.name == "upstream.proxy.attempt")
            .expect("attempt");
        assert_eq!(attempt.outcome, "error");
        assert_eq!(trace_str(attempt, "error.kind"), Some("timeout"));
        let headers = spans
            .iter()
            .find(|span| span.name == "upstream.response_headers")
            .expect("response_headers");
        assert_eq!(headers.outcome, "complete");
        let body = spans
            .iter()
            .find(|span| span.name == "upstream.response_body")
            .expect("response_body");
        assert_eq!(body.outcome, "error");
        assert_eq!(trace_str(body, "error.kind"), Some("timeout"));
        let release = spans
            .iter()
            .find(|span| span.name == "upstream.release_connection")
            .expect("release_connection");
        assert_eq!(release.outcome, "error");
        assert_eq!(trace_str(release, "error.kind"), Some("timeout"));
        mock.stop().await;
    }

    #[tokio::test]
    async fn trace_upstream_ttfb_timeout_reports_send_timeout() {
        let mock = Mock::run(|socket, _hits| async move {
            let _socket = socket;
            sleep(Duration::from_secs(2)).await;
        })
        .await;
        let (mut proxy, kind) = direct_proxy(&conf_timeouts(
            "2s",
            "2s",
            "2s",
            &format!("proxy_pass http://{};", mock.addr),
        ));
        proxy.read_timeout = Duration::from_millis(100);
        let (root, capture) = trace::build_test_root("http.request", 303, None, true, 1_000, 64);
        let response = trace::in_context(
            root.context(),
            forward_empty(
                Method::GET,
                "/ttfb-timeout",
                direct_headers(None),
                &kind,
                &proxy,
                direct_ctx(None),
                "/ttfb-timeout",
            ),
        )
        .await;
        assert_eq!(response.status(), StatusCode::GATEWAY_TIMEOUT);
        root.finish();
        let spans = trace_spans(&capture);
        let attempt = spans
            .iter()
            .find(|span| span.name == "upstream.proxy.attempt")
            .expect("attempt");
        assert_eq!(attempt.outcome, "error");
        assert_eq!(trace_str(attempt, "error.kind"), Some("send_timeout"));
        let headers = spans
            .iter()
            .find(|span| span.name == "upstream.response_headers")
            .expect("response_headers");
        assert_eq!(headers.outcome, "error");
        assert_eq!(trace_str(headers, "error.kind"), Some("send_timeout"));
        assert!(!spans
            .iter()
            .any(|span| span.name == "upstream.response_body"));
        let release = spans
            .iter()
            .find(|span| span.name == "upstream.release_connection")
            .expect("release_connection");
        assert_eq!(release.outcome, "error");
        mock.stop().await;
    }

    // ---------- P0-06: HTTPS к обычному HTTP/1.1 upstream ----------

    struct Pki {
        params: rcgen::CertificateParams,
        key: rcgen::KeyPair,
    }

    impl Pki {
        fn new() -> Self {
            let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
            params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::KeyCertSign,
                rcgen::KeyUsagePurpose::DigitalSignature,
            ];
            let key = rcgen::KeyPair::generate().unwrap();
            Self { params, key }
        }

        fn pem(&self) -> String {
            self.params.self_signed(&self.key).unwrap().pem()
        }

        /// `client == false` — serverAuth сертификат, `true` — ClientAuth.
        fn issue(&self, names: &[&str], client: bool) -> (String, String) {
            let key = rcgen::KeyPair::generate().unwrap();
            let mut params = rcgen::CertificateParams::new(
                names
                    .iter()
                    .map(|name| name.to_string())
                    .collect::<Vec<_>>(),
            )
            .unwrap();
            params.key_usages = vec![
                rcgen::KeyUsagePurpose::DigitalSignature,
                rcgen::KeyUsagePurpose::KeyEncipherment,
            ];
            params.extended_key_usages = vec![if client {
                rcgen::ExtendedKeyUsagePurpose::ClientAuth
            } else {
                rcgen::ExtendedKeyUsagePurpose::ServerAuth
            }];
            let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
            let cert = params.signed_by(&key, &issuer).unwrap();
            (cert.pem(), key.serialize_pem())
        }
    }

    fn conf_path(path: &std::path::Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    fn tls_server_config(
        cert_pem: &str,
        key_pem: &str,
        client_ca: Option<&str>,
        alpn: &[&str],
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> Arc<rustls::ServerConfig> {
        use rustls::pki_types::pem::PemObject;
        let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
            rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
                .collect::<Result<_, _>>()
                .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
        let provider = crate::tls::ring_provider();
        let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(versions)
            .unwrap();
        let builder = match client_ca {
            Some(pem) => {
                let mut roots = rustls::RootCertStore::empty();
                for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    roots.add(cert.unwrap()).unwrap();
                }
                let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                    Arc::new(roots),
                    provider,
                )
                .build()
                .unwrap();
                builder.with_client_cert_verifier(verifier)
            }
            None => builder.with_no_client_auth(),
        };
        let mut config = builder.with_single_cert(certs, key).unwrap();
        config.alpn_protocols = alpn.iter().map(|item| item.as_bytes().to_vec()).collect();
        Arc::new(config)
    }

    #[derive(Clone, Debug)]
    struct TlsSeen {
        sni: Option<String>,
        alpn: Option<String>,
        handshake: String,
        heads: Vec<String>,
    }

    struct TlsMock {
        addr: SocketAddr,
        seen: Arc<Mutex<Vec<TlsSeen>>>,
        accepts: Arc<AtomicU32>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl TlsMock {
        async fn start(config: Arc<rustls::ServerConfig>, keep: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let acceptor = tokio_rustls::TlsAcceptor::from(config);
            let seen: Arc<Mutex<Vec<TlsSeen>>> = Arc::new(Mutex::new(Vec::new()));
            let accepts = Arc::new(AtomicU32::new(0));
            let shutdown = CancellationToken::new();
            let stop = shutdown.clone();
            let seen_loop = Arc::clone(&seen);
            let opened = Arc::clone(&accepts);
            let task = tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        () = stop.cancelled() => break,
                        result = listener.accept() => result,
                    };
                    let Ok((socket, _)) = accepted else { break };
                    opened.fetch_add(1, Ordering::SeqCst);
                    let acceptor = acceptor.clone();
                    let seen = Arc::clone(&seen_loop);
                    tokio::spawn(async move {
                        let Ok(Ok(tls)) =
                            timeout(Duration::from_secs(5), acceptor.accept(socket)).await
                        else {
                            return;
                        };
                        let (sni, alpn, handshake) = {
                            let connection = tls.get_ref().1;
                            (
                                connection.server_name().map(str::to_string),
                                connection
                                    .alpn_protocol()
                                    .map(|item| String::from_utf8_lossy(item).into_owned()),
                                format!("{:?}", connection.handshake_kind()),
                            )
                        };
                        let idx = {
                            let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                            list.push(TlsSeen {
                                sni,
                                alpn,
                                handshake,
                                heads: Vec::new(),
                            });
                            list.len() - 1
                        };
                        let mut stream = tls;
                        loop {
                            let Some((head, _body)) = read_tls_message(&mut stream).await else {
                                break;
                            };
                            {
                                let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                                list[idx].heads.push(head);
                            }
                            let response: &[u8] = if keep {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                            } else {
                                b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                            };
                            if stream.write_all(response).await.is_err() {
                                break;
                            }
                            if !keep {
                                break;
                            }
                        }
                    });
                }
            });
            Self {
                addr,
                seen,
                accepts,
                shutdown,
                task,
            }
        }

        fn seen(&self) -> Vec<TlsSeen> {
            self.seen
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .clone()
        }

        async fn stop(self) {
            self.shutdown.cancel();
            let _ = self.task.await;
        }
    }

    async fn read_tls_message<S: tokio::io::AsyncRead + Unpin>(
        stream: &mut S,
    ) -> Option<(String, Vec<u8>)> {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        let end = loop {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                return None;
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
                break pos;
            }
            if buf.len() > 64 * 1024 {
                return None;
            }
        };
        let head = String::from_utf8_lossy(&buf[..end]).into_owned();
        let mut body = buf[end + 4..].to_vec();
        let need = head
            .lines()
            .find_map(|line| {
                let (name, value) = line.split_once(':')?;
                if name.eq_ignore_ascii_case("content-length") {
                    value.trim().parse::<usize>().ok()
                } else {
                    None
                }
            })
            .unwrap_or(0);
        while body.len() < need {
            let n = stream.read(&mut tmp).await.ok()?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(need);
        Some((head, body))
    }

    #[tokio::test]
    async fn https_upstream_with_trusted_ca_and_verify_on_is_200() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
        let config = tls_server_config(&cert, &key, None, &["h2", "http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, false).await;
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, pki.pem()).unwrap();
        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                mock.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET /secure HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200") && body.ends_with("ok"), "{body}");
        let body = ask(
            running.addr,
            "POST /submit HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
        )
        .await;
        assert!(body.contains("200") && body.ends_with("ok"), "{body}");
        let seen = mock.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        for (index, item) in seen.iter().enumerate() {
            assert_eq!(
                item.alpn.as_deref(),
                Some("http/1.1"),
                "ALPN must be http/1.1 only: {seen:?}"
            );
            assert_eq!(item.sni, None, "SNI is off by default");
            assert_eq!(
                item.handshake,
                if index == 0 {
                    "Some(Full)"
                } else {
                    "Some(Resumed)"
                },
                "TLS session resumption is on by default"
            );
        }
        assert!(seen[0].heads[0].starts_with("GET /secure"), "{seen:?}");
        let second = seen[1].heads[0].to_ascii_lowercase();
        assert!(second.starts_with("post /submit"), "{second}");
        assert!(second.contains("content-length: 5"), "{second}");
        assert!(
            second.contains(&format!("host: 127.0.0.1:{}", mock.addr.port())),
            "{second}"
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_without_trusted_ca_is_502() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
        let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, false).await;
        let running = Running::boot(&conf(
            "",
            &format!("proxy_pass https://127.0.0.1:{};", mock.addr.port()),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("502"), "{body}");
        let seen = mock.seen();
        assert!(
            seen.iter().all(|item| item.heads.is_empty()),
            "untrusted upstream must not receive HTTP: {seen:?}"
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_verify_off_is_200_and_warns() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["localhost"], false);
        let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, false).await;
        let (running, _proxy, loaded) = Running::boot_watched(&conf(
            "",
            &format!(
                "proxy_ssl_verify off;\nproxy_pass https://127.0.0.1:{};",
                mock.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200") && body.ends_with("ok"), "{body}");
        assert!(
            loaded
                .warnings
                .iter()
                .any(|warning| warning.contains("proxy_ssl_verify off")),
            "{:?}",
            loaded.warnings
        );
        let seen = mock.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].sni, None);
        assert_eq!(seen[0].alpn.as_deref(), Some("http/1.1"));
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_sni_name_and_host_are_independent() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        // Сертификат только для localhost: подключение по 127.0.0.1 проверяет
        // именно proxy_ssl_name, а не адрес и не Host.
        let (cert, key) = pki.issue(&["localhost"], false);
        let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, false).await;
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, pki.pem()).unwrap();
        let base = format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name localhost;\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        );

        let running = Running::boot(&conf(
            "",
            &format!("proxy_ssl_server_name on;\nproxy_set_header Host example.test;\n{base}"),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET /sni-on HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "SNI on: {body}");
        running.stop().await;

        let running =
            Running::boot(&conf("", &format!("proxy_ssl_server_name off;\n{base}"))).await;
        let body = ask(
            running.addr,
            "GET /sni-off HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "SNI off still verifies name: {body}");
        running.stop().await;

        for flag in ["on", "off"] {
            let running = Running::boot(&conf(
                "",
                &format!(
                    "proxy_ssl_server_name {flag};\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name wrong.test;\nproxy_pass https://127.0.0.1:{};",
                    conf_path(&ca_path),
                    mock.addr.port()
                ),
            ))
            .await;
            let body = ask(
                running.addr,
                "GET /mismatch HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(body.contains("502"), "name mismatch, SNI {flag}: {body}");
            running.stop().await;
        }

        let seen = mock.seen();
        let successful: Vec<_> = seen
            .iter()
            .filter(|item| !item.heads.is_empty())
            .cloned()
            .collect();
        assert_eq!(successful.len(), 2, "{seen:?}");
        assert_eq!(successful[0].sni.as_deref(), Some("localhost"));
        let first_head = successful[0].heads[0].to_ascii_lowercase();
        assert!(first_head.contains("host: example.test"), "{first_head}");
        assert!(!first_head.contains("host: localhost"), "{first_head}");
        assert_eq!(successful[1].sni, None, "SNI off sends no server_name");
        let second_head = successful[1].heads[0].to_ascii_lowercase();
        assert!(
            second_head.contains(&format!("host: 127.0.0.1:{}", mock.addr.port())),
            "{second_head}"
        );
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_group_default_tls_name_is_group_name() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["backend"], false);
        let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, false).await;
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, pki.pem()).unwrap();
        let running = Running::boot(&conf(
            &format!("upstream backend {{ server 127.0.0.1:{}; }}", mock.addr.port()),
            &format!(
                "proxy_ssl_server_name on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://backend;",
                conf_path(&ca_path)
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
        let seen = mock.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].sni.as_deref(), Some("backend"));
        let head = seen[0].heads[0].to_ascii_lowercase();
        assert!(head.contains("host: backend"), "{head}");
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_mtls_requires_and_presents_client_certificate() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (server_cert, server_key) = pki.issue(&["127.0.0.1"], false);
        let (client_cert, client_key) = pki.issue(&["client.test"], true);
        let ca_pem = pki.pem();
        let config = tls_server_config(
            &server_cert,
            &server_key,
            Some(&ca_pem),
            &["http/1.1"],
            &[&TLS12, &TLS13],
        );
        let mock = TlsMock::start(config, false).await;
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, ca_pem).unwrap();
        std::fs::write(&cert_path, client_cert).unwrap();
        std::fs::write(&key_path, client_key).unwrap();

        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                mock.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("502"), "mTLS without client cert: {body}");
        running.stop().await;

        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_certificate \"{}\";\nproxy_ssl_certificate_key \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                conf_path(&cert_path),
                conf_path(&key_path),
                mock.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            body.contains("200") && body.ends_with("ok"),
            "mTLS with pair: {body}"
        );
        running.stop().await;

        let bad = dir.path().join("bad.conf");
        let load = |text: &str| -> String {
            let path = dir.path().join("bad.conf");
            std::fs::write(&path, text).unwrap();
            crate::config::load(&path).unwrap_err().to_string()
        };
        let _ = bad;
        let only_cert = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; }} }} }}",
            conf_path(&cert_path)
        ));
        assert!(
            only_cert.contains("proxy_ssl_certificate_key"),
            "{only_cert}"
        );
        let only_key = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&key_path)
        ));
        assert!(only_key.contains("proxy_ssl_certificate_key"), "{only_key}");
        let stranger_key = dir.path().join("stranger.key");
        std::fs::write(
            &stranger_key,
            rcgen::KeyPair::generate().unwrap().serialize_pem(),
        )
        .unwrap();
        let mismatch = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&cert_path),
            conf_path(&stranger_key)
        ));
        assert!(mismatch.contains("proxy_ssl_certificate"), "{mismatch}");
        let bogus_key = dir.path().join("bogus.key");
        std::fs::write(&bogus_key, "not a private key").unwrap();
        let bogus = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&cert_path),
            conf_path(&bogus_key)
        ));
        assert!(bogus.contains("proxy_ssl_certificate_key"), "{bogus}");
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_protocols_and_alpn_policy_are_enforced() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["127.0.0.1"], false);
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, pki.pem()).unwrap();
        let trusted = format!("proxy_ssl_trusted_certificate \"{}\";", conf_path(&ca_path));

        let only12 = TlsMock::start(
            tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12]),
            false,
        )
        .await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_protocols TLSv1.3;\n{trusted}\nproxy_pass https://127.0.0.1:{};",
                only12.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            body.contains("502"),
            "TLS1.3-only client vs TLS1.2 server: {body}"
        );
        running.stop().await;

        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_protocols TLSv1.2;\n{trusted}\nproxy_pass https://127.0.0.1:{};",
                only12.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            body.contains("200"),
            "TLS1.2 allowed by proxy_ssl_protocols: {body}"
        );
        running.stop().await;
        only12.stop().await;

        // Сервер согласен только на h2 → клиент с ALPN http/1.1 не договаривается.
        let h2_only = TlsMock::start(
            tls_server_config(&cert, &key, None, &["h2"], &[&TLS12, &TLS13]),
            false,
        )
        .await;
        let running = Running::boot(&conf(
            "",
            &format!(
                "{trusted}\nproxy_pass https://127.0.0.1:{};",
                h2_only.addr.port()
            ),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(
            body.contains("502"),
            "h2-only upstream must fail ALPN: {body}"
        );
        running.stop().await;
        h2_only.stop().await;
    }

    #[tokio::test]
    async fn https_upstream_handshake_timeout_is_504() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let stalled = listener.local_addr().unwrap();
        let hold = tokio::spawn(async move {
            if let Ok((socket, _)) = listener.accept().await {
                sleep(Duration::from_secs(10)).await;
                drop(socket);
            }
        });
        let running = Running::boot(&conf_timeouts(
            "1s",
            "2s",
            "2s",
            &format!("proxy_pass https://127.0.0.1:{};", stalled.port()),
        ))
        .await;
        let started = Instant::now();
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("504"), "{body}");
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
        running.stop().await;
        hold.abort();
    }

    #[tokio::test]
    async fn https_keepalive_pool_reuses_one_profile_and_isolates_other_profile() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["a.test", "b.test"], false);
        let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, true).await;
        let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nupstream backend {{ server 127.0.0.1:{}; keepalive 2; }}\nserver {{\nlisten 127.0.0.1:0;\nlocation /a {{\nproxy_http_version 1.1;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;\nproxy_ssl_name a.test;\nproxy_pass https://backend;\n}}\nlocation /b {{\nproxy_http_version 1.1;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;\nproxy_ssl_name b.test;\nproxy_pass https://backend;\n}}\n}}\n}}\n",
            mock.addr.port()
        );
        let running = Running::boot(&text).await;
        for _ in 0..2 {
            let body = ask(
                running.addr,
                "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(body.contains("200"), "{body}");
        }
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            1,
            "same TLS profile must reuse the HTTP/1.1 keepalive connection"
        );
        let seen = mock.seen();
        assert_eq!(seen.len(), 1, "{seen:?}");
        assert_eq!(seen[0].sni.as_deref(), Some("a.test"));
        assert_eq!(seen[0].heads.len(), 2, "{seen:?}");
        assert!(seen[0].heads.iter().all(|head| head.starts_with("GET /a")));

        let body = ask(
            running.addr,
            "GET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
        assert_eq!(
            mock.accepts.load(Ordering::SeqCst),
            2,
            "different TLS profile must not reuse the pooled connection"
        );
        let seen = mock.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[1].sni.as_deref(), Some("b.test"));
        assert_eq!(seen[1].heads.len(), 1, "{seen:?}");
        assert!(seen[1].heads[0].starts_with("GET /b"));
        for item in &seen {
            assert_eq!(item.alpn.as_deref(), Some("http/1.1"));
            let head = item.heads[0].to_ascii_lowercase();
            assert!(head.contains("host: backend"), "group name as Host: {head}");
        }
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn https_pool_key_separates_scheme_verify_name_and_mtls_profiles() {
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["localhost"], false);
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        let cert_path = dir.path().join("client.pem");
        let key_path = dir.path().join("client.key");
        std::fs::write(&ca_path, pki.pem()).unwrap();
        std::fs::write(&cert_path, cert).unwrap();
        std::fs::write(&key_path, key).unwrap();
        let ca = conf_path(&ca_path);
        let text = format!(
            "events {{}} http {{ upstream backend {{ server 127.0.0.1:8443; }} server {{ listen 127.0.0.1:9; \
             location /plain {{ proxy_pass http://backend; }} \
             location /on {{ proxy_pass https://backend; }} \
             location /off {{ proxy_ssl_verify off; proxy_pass https://backend; }} \
             location /name {{ proxy_ssl_name other.test; proxy_pass https://backend; }} \
             location /mtls {{ proxy_ssl_trusted_certificate \"{ca}\"; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; proxy_pass https://backend; }} \
             location /trusted {{ proxy_ssl_trusted_certificate \"{ca}\"; proxy_pass https://backend; }} \
            }} }}",
            conf_path(&cert_path),
            conf_path(&key_path)
        );
        let conf_path_file = dir.path().join("nginx.conf");
        std::fs::write(&conf_path_file, text).unwrap();
        let config = crate::config::load(&conf_path_file).unwrap();
        let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let keys: Vec<_> = config.sites[0]
            .locations
            .iter()
            .map(|location| location.proxy.as_ref().unwrap().pool_key(addr))
            .collect();
        assert_eq!(keys.len(), 6);
        assert!(!keys[0].secure && keys[0].profile_id == 0);
        for (left, right, what) in [
            (0usize, 1usize, "plain http != https"),
            (1, 2, "verify on != verify off"),
            (1, 3, "different effective TLS name"),
            (1, 4, "no mTLS != mTLS profile"),
            (1, 5, "webpki roots != custom trusted CA"),
        ] {
            assert_ne!(keys[left], keys[right], "{what}");
        }
        assert!(keys[1].secure && keys[1].verify && !keys[1].mtls);
        assert_eq!(keys[1].server_name, "backend");
        assert!(!keys[2].verify);
        assert_eq!(keys[3].server_name, "other.test");
        assert!(keys[4].mtls && keys[4].verify);
        for left in 0..keys.len() {
            for right in left + 1..keys.len() {
                assert_ne!(keys[left], keys[right], "keys {left} and {right}");
            }
        }
    }

    #[tokio::test]
    async fn https_upstream_session_reuse_off_disables_tls_resumption() {
        use rustls::version::{TLS12, TLS13};
        let pki = Pki::new();
        let (cert, key) = pki.issue(&["127.0.0.1"], false);
        let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
        let mock = TlsMock::start(config, false).await;
        let dir = tempfile::tempdir().unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, pki.pem()).unwrap();
        let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_session_reuse off;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                mock.addr.port()
            ),
        ))
        .await;
        for _ in 0..2 {
            let body = ask(
                running.addr,
                "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
            )
            .await;
            assert!(body.contains("200"), "{body}");
        }
        let seen = mock.seen();
        assert_eq!(seen.len(), 2, "{seen:?}");
        assert_eq!(seen[0].handshake, "Some(Full)");
        assert_eq!(
            seen[1].handshake, "Some(Full)",
            "proxy_ssl_session_reuse off must disable TLS resumption: {seen:?}"
        );
        running.stop().await;
        mock.stop().await;
    }

    #[tokio::test]
    async fn plain_http_host_and_proxy_host_use_logical_group_or_direct_name() {
        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            &format!("upstream backend {{ server {}; }}", mock.addr),
            "proxy_pass http://backend;",
        ))
        .await;
        let body = ask(
            running.addr,
            "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
        let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
        assert!(
            head.contains("host: backend"),
            "default Host is $proxy_host: {head}"
        );
        running.stop().await;
        mock.stop().await;

        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            &format!("upstream backend {{ server {}; }}", mock.addr),
            "proxy_set_header Host $proxy_host;\nproxy_pass http://backend;",
        ))
        .await;
        let body = ask(
            running.addr,
            "GET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
        let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
        assert!(head.contains("host: backend"), "Host: $proxy_host: {head}");
        running.stop().await;
        mock.stop().await;

        let mock = Mock::serve(
            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
            false,
        )
        .await;
        let running = Running::boot(&conf(
            "",
            &format!("proxy_pass http://localhost:{};", mock.addr.port()),
        ))
        .await;
        let body = ask(
            running.addr,
            "GET /c HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
        let head = mock.hits.lock().unwrap_or_else(|err| err.into_inner())[0].to_ascii_lowercase();
        assert!(
            head.contains(&format!("host: localhost:{}", mock.addr.port())),
            "direct Host keeps logical name: {head}"
        );
        running.stop().await;
        mock.stop().await;
    }
}
