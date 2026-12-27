use super::*;

#[derive(Debug, Clone)]
pub enum Target {
    Addr(SocketAddr),
    Group(Arc<Group>),
    /// A literal hostname from `proxy_pass`. `static_addrs` holds the
    /// addresses resolved through the OS at configuration time when there is
    /// no nginx `resolver`; with a resolver the list is empty and the address
    /// set is resolved through the async DNS core for every request (the core
    /// caches it for the DNS TTL).
    Host(Arc<HostTarget>),
}

/// Resolved hostname target. `cursor` rotates the first address tried between
/// requests (round-robin over the addresses returned by the resolver).
#[derive(Debug)]
pub struct HostTarget {
    pub(super) host: String,
    pub(super) port: u16,
    pub(super) static_addrs: Vec<SocketAddr>,
    pub(super) cursor: std::sync::atomic::AtomicUsize,
}

impl HostTarget {
    pub(crate) fn new(host: String, port: u16, static_addrs: Vec<SocketAddr>) -> Arc<Self> {
        Arc::new(Self {
            host,
            port,
            static_addrs,
            cursor: std::sync::atomic::AtomicUsize::new(0),
        })
    }

    /// Next starting index for a set of `len` freshly obtained addresses.
    pub(super) fn next_start(&self, len: usize) -> usize {
        if len <= 1 {
            return 0;
        }
        self.cursor
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            % len
    }

    /// Addresses resolved at startup (empty when a resolver supplies them
    /// asynchronously). Used by the CONNECT tunnel path, which is synchronous.
    pub(crate) fn startup_addrs(&self) -> &[SocketAddr] {
        &self.static_addrs
    }
}

/// One resolved address of a `resolve` slot. Non-SRV slots share the
/// configured port, weight and backup flag. SRV slots carry the record port,
/// the effective weight and whether this address is a backup (worse SRV
/// priority, or the configured server is already `backup`).
#[derive(Debug, Clone)]
pub(crate) struct ResolvedAddr {
    pub(crate) addr: SocketAddr,
    pub(crate) weight: u32,
    pub(crate) backup: bool,
    current_weight: i32,
}

/// One `server hostname ... resolve` slot from an upstream block.
///
/// The configured slot (passive-health settings, down, route) never changes;
/// only [`DynamicState`] is replaced when the async DNS core returns a new
/// address set. The core owns the DNS TTL cache, negative caching and
/// single-flight coalescing, so callers may refresh on every request: an
/// unexpired record is a cheap cached lookup and concurrent refreshes after
/// TTL expiry share one network query.
#[derive(Debug)]
pub(crate) struct DynamicPeer {
    pub(crate) host: String,
    pub(crate) port: u16,
    /// Present for `server hostname service=... resolve`. The SRV owner name
    /// is built from this value and [`Self::host`].
    pub(crate) service: Option<String>,
    pub(crate) resolver: Arc<crate::dns::Resolver>,
    pub(crate) state: Mutex<DynamicState>,
}

#[derive(Debug, Default)]
pub(crate) struct DynamicState {
    /// Last successfully resolved addresses. For non-SRV this is `host` plus
    /// the configured port. For SRV each entry carries the record port.
    /// Kept when a later refresh fails, so a transient DNS outage does not
    /// remove a working backend.
    pub(crate) addrs: Vec<SocketAddr>,
    /// Per-address metadata aligned with [`Self::addrs`].
    pub(crate) resolved: Vec<ResolvedAddr>,
    /// Round-robin cursor for addresses of a non-SRV slot.
    pub(crate) cursor: usize,
}

impl DynamicPeer {
    pub(crate) fn new(host: String, port: u16, resolver: Arc<crate::dns::Resolver>) -> Arc<Self> {
        Arc::new(Self {
            host,
            port,
            service: None,
            resolver,
            state: Mutex::new(DynamicState::default()),
        })
    }

    pub(crate) fn with_service(
        host: String,
        service: String,
        resolver: Arc<crate::dns::Resolver>,
    ) -> Arc<Self> {
        Arc::new(Self {
            host,
            port: 0,
            service: Some(service),
            resolver,
            state: Mutex::new(DynamicState::default()),
        })
    }

    pub(crate) fn is_srv(&self) -> bool {
        self.service.is_some()
    }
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
    /// Present for `server hostname:port ... resolve`; `addr` is then only a
    /// placeholder carrying the configured port and is never dialled.
    pub(crate) dynamic: Option<Arc<DynamicPeer>>,
    /// `server unix:/path;` in an upstream block. `addr` is then only a
    /// placeholder; the endpoint is dialled only by the application protocols
    /// (FastCGI), the HTTP balancer skips it.
    pub(crate) unix: Option<std::path::PathBuf>,
}

#[derive(Debug, Clone)]
pub struct SetHeader {
    pub name: String,
    pub value: HeaderVal,
    /// Значение-шаблон, не входящее в legacy-набор (`$host`, `$remote_addr`,
    /// `$http_*`, `$proxy_add_x_forwarded_for`). Раскрывается в `http.rs`
    /// после access/auth (там доступны `auth_request_set`-переменные) и
    /// заменяется на `HeaderVal::Literal`; `None` — legacy-значение.
    pub template: Option<Template>,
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

/// `proxy_method`: литеральный HTTP-метод (проверен при загрузке) либо
/// шаблон, раскрываемый на запросе.
#[derive(Debug, Clone)]
pub enum ProxyMethod {
    Literal(Method),
    Template(Template),
}

/// `proxy_set_body`: готовые байты либо шаблон для раскрытия на запросе.
#[derive(Debug, Clone)]
pub enum ProxyBody {
    Literal(Bytes),
    Template(Template),
}

/// `proxy_ignore_headers` — битовая маска, как `ngx_http_upstream_ignore_headers_masks`.
pub const IGNORE_X_ACCEL_REDIRECT: u32 = 1 << 0;
pub const IGNORE_X_ACCEL_EXPIRES: u32 = 1 << 1;
pub const IGNORE_X_ACCEL_LIMIT_RATE: u32 = 1 << 2;
pub const IGNORE_X_ACCEL_BUFFERING: u32 = 1 << 3;
pub const IGNORE_X_ACCEL_CHARSET: u32 = 1 << 4;
pub const IGNORE_EXPIRES: u32 = 1 << 5;
pub const IGNORE_CACHE_CONTROL: u32 = 1 << 6;
pub const IGNORE_SET_COOKIE: u32 = 1 << 7;
pub const IGNORE_VARY: u32 = 1 << 8;

/// Имена `proxy_ignore_headers` (nginx принимает их без учёта регистра).
pub fn ignore_header_bit(name: &str) -> Option<u32> {
    Some(match name.to_ascii_lowercase().as_str() {
        "x-accel-redirect" => IGNORE_X_ACCEL_REDIRECT,
        "x-accel-expires" => IGNORE_X_ACCEL_EXPIRES,
        "x-accel-limit-rate" => IGNORE_X_ACCEL_LIMIT_RATE,
        "x-accel-buffering" => IGNORE_X_ACCEL_BUFFERING,
        "x-accel-charset" => IGNORE_X_ACCEL_CHARSET,
        "expires" => IGNORE_EXPIRES,
        "cache-control" => IGNORE_CACHE_CONTROL,
        "set-cookie" => IGNORE_SET_COOKIE,
        "vary" => IGNORE_VARY,
        _ => return None,
    })
}

/// Заголовки, которые nginx по умолчанию не отдаёт клиенту
/// (`ngx_http_proxy_hide_headers`); `proxy_pass_header` снимает запрет.
pub const DEFAULT_HIDE_HEADERS: &[&str] = &[
    "date",
    "server",
    "x-pad",
    "x-accel-expires",
    "x-accel-redirect",
    "x-accel-limit-rate",
    "x-accel-buffering",
    "x-accel-charset",
];

#[derive(Debug)]
pub struct Group {
    pub(crate) peers: Vec<Peer>,
    pub(crate) keepalive: u32,
    /// `keepalive_timeout` из upstream-блока (nginx default 60s, 0 — без
    /// таймаута). Используется HTTP- и FastCGI-пулами.
    pub(crate) keepalive_timeout: Duration,
    /// `keepalive_time` (nginx default 1h): максимальное время жизни
    /// keepalive-соединения от создания до возврата в пул.
    pub(crate) keepalive_time: Duration,
    /// `keepalive_requests` (nginx default 1000): максимум запросов через
    /// одно keepalive-соединение.
    pub(crate) keepalive_requests: u32,
    /// В nginx группа из одного основного server'а игнорирует
    /// `max_fails`/`fail_timeout` (docs: single server never unavailable).
    single_primary: bool,
    pub(super) balance: Balance,
    pub(super) sticky: Option<Sticky>,
    pub(super) inner: Mutex<Inner>,
    pub(super) pool: Mutex<HashMap<PoolKey, VecDeque<Idle>>>,
    /// Idle-соединения FastCGI этого upstream-блока. Отдельно от HTTP-пула:
    /// протоколы и владельцы соединений не смешиваются.
    pub(crate) fcgi_pool: Mutex<VecDeque<crate::apps::pool::Idle>>,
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
pub(crate) enum Sticky {
    Cookie {
        name: String,
        max_age: Option<u64>,
        domain: Option<String>,
        path: Option<String>,
        httponly: bool,
        secure: bool,
        samesite: Option<String>,
    },
    Route(RouteKey),
}

#[derive(Debug, Clone)]
pub(crate) enum RouteKey {
    RequestUri,
    Uri,
    RemoteAddr,
    Arg(String),
    Cookie(String),
}

#[derive(Debug)]
pub(super) struct Inner {
    pub(super) weights: Vec<i32>,
    /// Per configured server slot, passive health keyed by actual address.
    /// Static peers have exactly one entry; a `resolve` slot gets one entry per
    /// currently known resolved address (nginx treats each resolved address as
    /// a separate peer for health accounting).
    pub(super) fails: Vec<HashMap<SocketAddr, Fail>>,
    pub(super) conns: Vec<u32>,
    pub(super) header_us: Vec<u64>,
    pub(super) header_n: Vec<u32>,
    pub(super) last_us: Vec<u64>,
    pub(super) last_n: Vec<u32>,
    pub(super) rng: u64,
}

#[derive(Debug)]
pub(super) struct Fail {
    pub(super) count: u32,
    pub(super) until: Option<Instant>,
    /// Полуоткрытое состояние: после истечения `fail_timeout` ровно один
    /// запрос-проба может быть отправлен на peer. Остальные пропускаются,
    /// пока проба не завершится успехом/ошибкой или не будет отменена.
    pub(super) probing: bool,
}

impl Fail {
    fn new() -> Self {
        Self {
            count: 0,
            until: None,
            probing: false,
        }
    }
}

impl Group {
    pub(crate) fn new(
        peers: Vec<Peer>,
        keepalive: u32,
        keepalive_timeout: Duration,
        keepalive_time: Duration,
        keepalive_requests: u32,
        balance: Balance,
        sticky: Option<Sticky>,
    ) -> Arc<Self> {
        let count = peers.len();
        // A dynamically resolved server can stand for several addresses; do
        // not apply nginx's single-static-server exemption to it.
        let single_primary = peers.iter().filter(|peer| !peer.backup).count() == 1
            && peers.iter().all(|peer| peer.dynamic.is_none());
        let seed = peers.iter().fold(0x9E37_79B9_7F4A_7C15u64, |acc, peer| {
            acc.wrapping_mul(31)
                .wrapping_add(u64::from(peer.addr.port()))
                .wrapping_add(crc32(peer_identity(peer).as_bytes()) as u64)
        });
        let fails = peers
            .iter()
            .map(|peer| {
                let mut map = HashMap::new();
                if peer.dynamic.is_none() {
                    map.insert(peer.addr, Fail::new());
                }
                map
            })
            .collect();
        Arc::new(Self {
            peers,
            keepalive,
            keepalive_timeout,
            keepalive_time,
            keepalive_requests,
            single_primary,
            balance,
            sticky,
            inner: Mutex::new(Inner {
                weights: vec![0; count],
                fails,
                conns: vec![0; count],
                header_us: vec![0; count],
                header_n: vec![0; count],
                last_us: vec![0; count],
                last_n: vec![0; count],
                rng: seed,
            }),
            pool: Mutex::new(HashMap::new()),
            fcgi_pool: Mutex::new(VecDeque::new()),
        })
    }

    /// Живые адреса: сначала обычные, потом backup. Порядок — как в конфиге.
    pub(crate) fn live_addrs(&self) -> Vec<SocketAddr> {
        let mut primary = Vec::new();
        let mut backup = Vec::new();
        for peer in &self.peers {
            if peer.down || peer.unix.is_some() {
                continue;
            }
            if let Some(dynamic) = &peer.dynamic {
                let state = lock(&dynamic.state);
                if dynamic.is_srv() {
                    for resolved in &state.resolved {
                        if peer.backup || resolved.backup {
                            backup.push(resolved.addr);
                        } else {
                            primary.push(resolved.addr);
                        }
                    }
                    continue;
                }
            }
            let target = if peer.backup {
                &mut backup
            } else {
                &mut primary
            };
            if let Some(dynamic) = &peer.dynamic {
                let state = lock(&dynamic.state);
                target.extend(state.addrs.iter().copied());
            } else {
                target.push(peer.addr);
            }
        }
        primary.extend(backup);
        primary
    }

    /// Endpoints the application protocols can dial: TCP peers and
    /// `server unix:/path;` peers in configured order (primary, then backup),
    /// with `resolve` slots expanded to their current addresses. The HTTP
    /// balancer (see [`Group::live_addrs`]) only sees the TCP ones.
    pub(crate) fn live_endpoints(&self) -> Vec<crate::apps::Endpoint> {
        let mut primary = Vec::new();
        let mut backup = Vec::new();
        for peer in &self.peers {
            if peer.down {
                continue;
            }
            if let Some(dynamic) = &peer.dynamic {
                if dynamic.is_srv() {
                    let state = lock(&dynamic.state);
                    for resolved in &state.resolved {
                        let endpoint = crate::apps::Endpoint::Tcp(resolved.addr);
                        if peer.backup || resolved.backup {
                            backup.push(endpoint);
                        } else {
                            primary.push(endpoint);
                        }
                    }
                    continue;
                }
            }
            let target = if peer.backup {
                &mut backup
            } else {
                &mut primary
            };
            if let Some(path) = &peer.unix {
                target.push(crate::apps::Endpoint::Unix(path.clone()));
            } else if let Some(dynamic) = &peer.dynamic {
                let state = lock(&dynamic.state);
                target.extend(state.addrs.iter().copied().map(crate::apps::Endpoint::Tcp));
            } else {
                target.push(crate::apps::Endpoint::Tcp(peer.addr));
            }
        }
        primary.extend(backup);
        primary
    }

    /// Whether this group has any `server ... resolve` slot.
    pub(crate) fn has_dynamic(&self) -> bool {
        self.peers.iter().any(|peer| peer.dynamic.is_some())
    }

    /// Whether `addr` belongs to a currently usable peer of this group
    /// (including the last successfully resolved addresses).
    pub(crate) fn has_addr(&self, addr: SocketAddr) -> bool {
        self.peers.iter().any(|peer| {
            if peer.down || peer.unix.is_some() {
                return false;
            }
            match &peer.dynamic {
                Some(dynamic) => lock(&dynamic.state).addrs.contains(&addr),
                None => peer.addr == addr,
            }
        })
    }

    /// Whether this group has a live `server unix:/path;` peer (used by the
    /// FastCGI keepalive pool to validate the endpoint).
    pub(crate) fn has_unix(&self, path: &std::path::Path) -> bool {
        self.peers
            .iter()
            .any(|peer| !peer.down && peer.unix.as_deref() == Some(path))
    }

    /// Refresh every `resolve` slot through the async DNS core. A successful
    /// answer replaces the slot's address set; on error the last known
    /// addresses stay in place. `Err` is returned only when the group has no
    /// usable address at all after the refresh (first lookup failed and there
    /// are no static peers), so the caller can map the DNS error to 502/504.
    pub(crate) async fn refresh_dynamic(&self) -> Result<(), crate::dns::ResolveError> {
        let mut saw_dynamic = false;
        let mut last_error: Option<crate::dns::ResolveError> = None;
        for (index, peer) in self.peers.iter().enumerate() {
            let Some(dynamic) = &peer.dynamic else {
                continue;
            };
            saw_dynamic = true;
            let refreshed = if dynamic.is_srv() {
                Box::pin(refresh_srv_slot(dynamic, peer.weight, peer.backup)).await
            } else {
                Box::pin(refresh_addr_slot(dynamic)).await
            };
            match refreshed {
                Ok(next) if !next.is_empty() => {
                    {
                        let mut state = lock(&dynamic.state);
                        let next_addrs: Vec<SocketAddr> =
                            next.iter().map(|entry| entry.addr).collect();
                        if state.addrs != next_addrs {
                            state.addrs = next_addrs;
                            state.resolved = next;
                            state.cursor = 0;
                        } else {
                            // Keep smooth weighted round-robin counters when
                            // the address set is unchanged. Refresh runs on
                            // every request, including cached DNS hits.
                            let mut next = next;
                            for entry in &mut next {
                                if let Some(old) =
                                    state.resolved.iter().find(|old| old.addr == entry.addr)
                                {
                                    entry.current_weight = old.current_weight;
                                }
                            }
                            state.resolved = next;
                        }
                    }
                    // Drop passive-health entries for addresses that are no
                    // longer returned. Idle pool connections are keyed by the
                    // actual address and simply stop being checkable out.
                    let addrs = lock(&dynamic.state).addrs.clone();
                    let mut inner = lock(&self.inner);
                    if let Some(fails) = inner.fails.get_mut(index) {
                        fails.retain(|addr, _| addrs.contains(addr));
                    }
                }
                Ok(_) => {
                    last_error.get_or_insert(crate::dns::ResolveError::NoData);
                }
                Err(error) => {
                    last_error.get_or_insert(error);
                }
            }
        }
        if !saw_dynamic {
            return Ok(());
        }
        if self.live_endpoints().is_empty() {
            if let Some(error) = last_error {
                return Err(error);
            }
        }
        Ok(())
    }
}

async fn refresh_addr_slot(
    dynamic: &DynamicPeer,
) -> Result<Vec<ResolvedAddr>, crate::dns::ResolveError> {
    // Keep the DNS core's combined-family future off the caller's
    // stack: it is ~10 KiB and proxy/app request futures are large.
    let resolved = Box::pin(dynamic.resolver.resolve(&dynamic.host)).await?;
    if resolved.is_empty() {
        return Ok(Vec::new());
    }
    let mut next: Vec<SocketAddr> = resolved
        .into_iter()
        .map(|ip| SocketAddr::new(ip, dynamic.port))
        .collect();
    next.sort();
    next.dedup();
    Ok(next
        .into_iter()
        .map(|addr| ResolvedAddr {
            addr,
            weight: 1,
            backup: false,
            current_weight: 0,
        })
        .collect())
}

async fn refresh_srv_slot(
    dynamic: &DynamicPeer,
    configured_weight: u32,
    configured_backup: bool,
) -> Result<Vec<ResolvedAddr>, crate::dns::ResolveError> {
    let service = dynamic
        .service
        .as_deref()
        .ok_or(crate::dns::ResolveError::NoData)?;
    let qname = crate::dns::srv_query_name(service, &dynamic.host);
    let records = Box::pin(dynamic.resolver.resolve_srv(&qname)).await?;
    let usable: Vec<_> = records
        .into_iter()
        .filter(|record| !record.target.is_empty())
        .collect();
    if usable.is_empty() {
        return Err(crate::dns::ResolveError::NoData);
    }
    let min_priority = usable
        .iter()
        .map(|record| record.priority)
        .min()
        .unwrap_or(0);
    let mut next = Vec::new();
    let mut last_error: Option<crate::dns::ResolveError> = None;
    for record in usable {
        if configured_backup && record.priority != min_priority {
            continue;
        }
        let backup = configured_backup || record.priority != min_priority;
        let weight = if configured_weight != 1 {
            configured_weight
        } else {
            u32::from(record.weight.max(1))
        };
        match Box::pin(dynamic.resolver.resolve(&record.target)).await {
            Ok(addresses) if !addresses.is_empty() => {
                for ip in addresses {
                    next.push(ResolvedAddr {
                        addr: SocketAddr::new(ip, record.port),
                        weight,
                        backup,
                        current_weight: 0,
                    });
                }
            }
            Ok(_) => {
                last_error.get_or_insert(crate::dns::ResolveError::NoData);
            }
            Err(error) => {
                last_error.get_or_insert(error);
            }
        }
    }
    if next.is_empty() {
        return Err(last_error.unwrap_or(crate::dns::ResolveError::NoData));
    }
    next.sort_by(|left, right| {
        left.backup
            .cmp(&right.backup)
            .then(left.addr.cmp(&right.addr))
    });
    next.dedup_by(|left, right| left.addr == right.addr);
    Ok(next)
}

impl Group {
    /// `tried` holds the `(slot, actual address)` attempts already made in
    /// this request. A static peer has one address; a `resolve` slot exposes
    /// each currently resolved address as a separate tryable peer.
    pub(super) fn pick(
        self: &Arc<Self>,
        tried: &[(usize, SocketAddr)],
        key: &Pick<'_>,
    ) -> Option<ConnGuard> {
        let mut inner = lock(&self.inner);
        let now = Instant::now();
        let index = select_available(self, &mut inner, tried, key, now)?;
        let (addr, probe) = pick_peer_addr(self, &mut inner, index, tried, now)?;
        inner.conns[index] = inner.conns[index].saturating_add(1);
        drop(inner);
        Some(ConnGuard {
            group: Arc::clone(self),
            index,
            addr,
            started: Instant::now(),
            headers_seen: false,
            health: HealthGuard {
                group: Arc::clone(self),
                index,
                addr,
                probe,
                settled: false,
            },
        })
    }

    pub(super) fn mark_fail(&self, index: usize, addr: SocketAddr) {
        let peer = &self.peers[index];
        if peer.max_fails == 0 || (!peer.backup && self.single_primary) {
            return;
        }
        let mut inner = lock(&self.inner);
        let fail = inner.fails[index].entry(addr).or_insert_with(Fail::new);
        fail.probing = false;
        fail.count = fail.count.saturating_add(1);
        if fail.count >= peer.max_fails {
            fail.until = Some(Instant::now() + peer.fail_timeout);
        }
    }

    pub(super) fn mark_ok(&self, index: usize, addr: SocketAddr) {
        let mut inner = lock(&self.inner);
        let fail = inner.fails[index].entry(addr).or_insert_with(Fail::new);
        fail.count = 0;
        fail.until = None;
        fail.probing = false;
    }

    fn cancel_probe(&self, index: usize, addr: SocketAddr) {
        let mut inner = lock(&self.inner);
        if let Some(fail) = inner.fails[index].get_mut(&addr) {
            fail.probing = false;
        }
    }

    /// Reserve one attempt for an app endpoint that belongs to this upstream
    /// group. `Ok(Some(guard))` — peer найден и доступен (для полуоткрытой
    /// пробы резервируется единственный слот); `Ok(None)` — адреса нет в
    /// группе (его ведёт кто-то другой); `Err(())` — peer недоступен.
    pub(crate) fn begin_peer_addr(
        self: &Arc<Self>,
        addr: SocketAddr,
    ) -> Result<Option<HealthGuard>, ()> {
        let mut inner = lock(&self.inner);
        let now = Instant::now();
        let mut found = false;
        for (index, peer) in self.peers.iter().enumerate() {
            if peer.down || peer.unix.is_some() {
                continue;
            }
            let matches = match &peer.dynamic {
                Some(dynamic) => lock(&dynamic.state).addrs.contains(&addr),
                None => peer.addr == addr,
            };
            if !matches {
                continue;
            }
            found = true;
            let ignored = !peer.backup && self.single_primary;
            let probe = if ignored {
                Some(false)
            } else {
                reserve_probe(
                    inner.fails[index].entry(addr).or_insert_with(Fail::new),
                    now,
                )
            };
            if let Some(probe) = probe {
                return Ok(Some(HealthGuard {
                    group: Arc::clone(self),
                    index,
                    addr,
                    probe,
                    settled: false,
                }));
            }
        }
        if found {
            Err(())
        } else {
            Ok(None)
        }
    }
}

/// RAII-резерв попытки к peer'у. Если future отменён (клиент закрыл
/// соединение), Drop снимает только полуоткрытую пробу — отмена не считается
/// ошибкой peer'а. Явные `ok`/`fail` фиксируют результат ровно один раз.
pub(crate) struct HealthGuard {
    group: Arc<Group>,
    index: usize,
    addr: SocketAddr,
    probe: bool,
    settled: bool,
}

impl HealthGuard {
    pub(crate) fn ok(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        self.group.mark_ok(self.index, self.addr);
    }

    pub(crate) fn fail(&mut self) {
        if self.settled {
            return;
        }
        self.settled = true;
        self.group.mark_fail(self.index, self.addr);
    }
}

impl Drop for HealthGuard {
    fn drop(&mut self) {
        if !self.settled && self.probe {
            self.group.cancel_probe(self.index, self.addr);
        }
    }
}

/// Доступен ли peer для выбора: не в периоде `fail_timeout` и не занят
/// единственной полуоткрытой пробой.
fn available(fail: &Fail, now: Instant) -> bool {
    match fail.until {
        Some(until) if now < until => false,
        Some(_) => !fail.probing,
        None => true,
    }
}

/// Проверить доступность и, если истёк `fail_timeout`, зарезервировать
/// полуоткрытую пробу. `None` — peer сейчас недоступен.
fn reserve_probe(fail: &mut Fail, now: Instant) -> Option<bool> {
    if !available(fail, now) {
        return None;
    }
    if fail.until.is_some() {
        fail.probing = true;
        Some(true)
    } else {
        Some(false)
    }
}

fn fail_entry(inner: &mut Inner, index: usize, addr: SocketAddr) -> &mut Fail {
    inner.fails[index].entry(addr).or_insert_with(Fail::new)
}

/// Availability for one concrete upstream address (per-address passive health).
fn addr_available(inner: &Inner, index: usize, addr: SocketAddr, now: Instant) -> bool {
    inner
        .fails
        .get(index)
        .and_then(|fails| fails.get(&addr))
        .is_none_or(|fail| available(fail, now))
}

fn slot_addrs_for_phase(peer: &Peer, backup: bool) -> Vec<SocketAddr> {
    if peer.down || peer.unix.is_some() {
        return Vec::new();
    }
    match &peer.dynamic {
        Some(dynamic) if dynamic.is_srv() => {
            let state = lock(&dynamic.state);
            state
                .resolved
                .iter()
                .filter(|resolved| (peer.backup || resolved.backup) == backup)
                .map(|resolved| resolved.addr)
                .collect()
        }
        Some(dynamic) if peer.backup == backup => lock(&dynamic.state).addrs.clone(),
        Some(_) => Vec::new(),
        None if peer.backup == backup => vec![peer.addr],
        None => Vec::new(),
    }
}

fn slot_weight_for_phase(peer: &Peer, backup: bool) -> u32 {
    match &peer.dynamic {
        Some(dynamic) if dynamic.is_srv() => {
            let state = lock(&dynamic.state);
            let total: u32 = state
                .resolved
                .iter()
                .filter(|resolved| (peer.backup || resolved.backup) == backup)
                .map(|resolved| resolved.weight.max(1))
                .sum();
            total.max(1)
        }
        _ => peer.weight,
    }
}

/// Whether the slot has at least one currently available address in `backup`.
fn peer_available(peers: &[Peer], inner: &Inner, index: usize, now: Instant, backup: bool) -> bool {
    slot_addrs_for_phase(&peers[index], backup)
        .into_iter()
        .any(|addr| addr_available(inner, index, addr, now))
}

fn slot_has_untried(
    peer: &Peer,
    inner: &Inner,
    index: usize,
    tried: &[(usize, SocketAddr)],
    now: Instant,
    backup: bool,
) -> bool {
    slot_addrs_for_phase(peer, backup)
        .into_iter()
        .any(|addr| !tried.contains(&(index, addr)) && addr_available(inner, index, addr, now))
}

fn select_available(
    group: &Group,
    inner: &mut Inner,
    tried: &[(usize, SocketAddr)],
    key: &Pick<'_>,
    now: Instant,
) -> Option<usize> {
    let mut blocked_primary = Vec::new();
    let mut blocked_backup = Vec::new();
    for (index, peer) in group.peers.iter().enumerate() {
        if !slot_has_untried(peer, inner, index, tried, now, false) {
            blocked_primary.push(index);
        }
        if !slot_has_untried(peer, inner, index, tried, now, true) {
            blocked_backup.push(index);
        }
    }
    if let Some(index) = sticky_peer(group, inner, &blocked_primary, key) {
        return Some(index);
    }
    if let Some(index) = method_peer(group, inner, &blocked_primary, false, key) {
        return Some(index);
    }
    method_peer(group, inner, &blocked_backup, true, key)
}

/// Pick one untried, available address for the selected slot and reserve its
/// half-open probe when its `fail_timeout` has expired. A non-SRV dynamic slot
/// rotates addresses with a cursor. An SRV slot uses smooth weighted
/// round-robin among the addresses of the current primary/backup phase.
fn pick_peer_addr(
    group: &Group,
    inner: &mut Inner,
    index: usize,
    tried: &[(usize, SocketAddr)],
    now: Instant,
) -> Option<(SocketAddr, bool)> {
    let peer = &group.peers[index];
    if let Some(dynamic) = &peer.dynamic {
        let mut state = lock(&dynamic.state);
        if dynamic.is_srv() {
            let backup_phase = peer.backup
                || !state.resolved.iter().any(|resolved| {
                    !resolved.backup
                        && !tried.contains(&(index, resolved.addr))
                        && addr_available(inner, index, resolved.addr, now)
                });
            let mut total = 0i32;
            let mut best: Option<usize> = None;
            let mut best_weight = i32::MIN;
            for (slot, resolved) in state.resolved.iter_mut().enumerate() {
                if (peer.backup || resolved.backup) != backup_phase {
                    continue;
                }
                if tried.contains(&(index, resolved.addr))
                    || !addr_available(inner, index, resolved.addr, now)
                {
                    continue;
                }
                let weight = i32::try_from(resolved.weight.max(1)).unwrap_or(i32::MAX);
                resolved.current_weight += weight;
                total += weight;
                if best.is_none() || resolved.current_weight > best_weight {
                    best = Some(slot);
                    best_weight = resolved.current_weight;
                }
            }
            let slot = best?;
            state.resolved[slot].current_weight -= total;
            let addr = state.resolved[slot].addr;
            let probe = reserve_probe(fail_entry(inner, index, addr), now)?;
            return Some((addr, probe));
        }
        let len = state.addrs.len();
        if len == 0 {
            return None;
        }
        let start = state.cursor % len;
        for offset in 0..len {
            let addr = state.addrs[(start + offset) % len];
            if tried.contains(&(index, addr)) || !addr_available(inner, index, addr, now) {
                continue;
            }
            let probe = reserve_probe(fail_entry(inner, index, addr), now)?;
            state.cursor = (start + offset + 1) % len;
            return Some((addr, probe));
        }
        None
    } else {
        let addr = peer.addr;
        if tried.contains(&(index, addr)) || !addr_available(inner, index, addr, now) {
            return None;
        }
        let probe = reserve_probe(fail_entry(inner, index, addr), now)?;
        Some((addr, probe))
    }
}

pub(super) fn choose(
    peers: &[Peer],
    inner: &mut Inner,
    tried: &[usize],
    backup: bool,
) -> Option<usize> {
    let now = Instant::now();
    let mut total = 0i32;
    let mut best: Option<usize> = None;
    let mut best_weight = i32::MIN;
    for (index, peer) in peers.iter().enumerate() {
        if tried.contains(&index) || peer.down || peer.unix.is_some() {
            continue;
        }
        if slot_addrs_for_phase(peer, backup).is_empty() {
            continue;
        }
        if !peer_available(peers, inner, index, now, backup) {
            continue;
        }
        let weight = i32::try_from(slot_weight_for_phase(peer, backup)).unwrap_or(i32::MAX);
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

pub(super) struct Pick<'a> {
    pub(super) client: IpAddr,
    pub(super) path: &'a str,
    pub(super) query: Option<&'a str>,
    pub(super) cookie: Option<&'a str>,
    pub(super) route: Option<&'a str>,
}

pub(super) struct ConnGuard {
    pub(super) group: Arc<Group>,
    pub(super) index: usize,
    /// Actual address dialled for this attempt (chosen from the dynamic
    /// slot's current address set or the static peer address).
    pub(super) addr: SocketAddr,
    pub(super) started: Instant,
    pub(super) headers_seen: bool,
    health: HealthGuard,
}

impl ConnGuard {
    pub(super) fn health_ok(&mut self) {
        self.health.ok();
    }

    pub(super) fn health_fail(&mut self) {
        self.health.fail();
    }

    pub(super) fn saw_headers(&mut self) {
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

#[allow(dead_code)]
pub(super) fn select(
    group: &Group,
    inner: &mut Inner,
    tried: &[usize],
    key: &Pick<'_>,
) -> Option<usize> {
    if let Some(index) = sticky_peer(group, inner, tried, key) {
        return Some(index);
    }
    if let Some(index) = method_peer(group, inner, tried, false, key) {
        return Some(index);
    }
    if let Some(index) = method_peer(group, inner, tried, true, key) {
        return Some(index);
    }
    None
}

pub(super) fn method_peer(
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

pub(super) fn sticky_peer(
    group: &Group,
    inner: &mut Inner,
    tried: &[usize],
    key: &Pick<'_>,
) -> Option<usize> {
    let sticky = group.sticky.as_ref()?;
    let now = Instant::now();
    match sticky {
        Sticky::Cookie { .. } => {
            let value = key.cookie?;
            group.peers.iter().enumerate().find_map(|(index, peer)| {
                if tried.contains(&index)
                    || peer.down
                    || peer.unix.is_some()
                    || peer_id(peer) != value
                {
                    return None;
                }
                if !peer_available(&group.peers, inner, index, now, false) {
                    return None;
                }
                Some(index)
            })
        }
        Sticky::Route(_) => {
            let value = key.route.filter(|value| !value.is_empty())?;
            group.peers.iter().enumerate().find_map(|(index, peer)| {
                if tried.contains(&index)
                    || peer.down
                    || peer.unix.is_some()
                    || peer.route.as_deref() != Some(value)
                {
                    return None;
                }
                if !peer_available(&group.peers, inner, index, now, false) {
                    return None;
                }
                Some(index)
            })
        }
    }
}

pub(super) fn eligible(
    peers: &[Peer],
    inner: &mut Inner,
    tried: &[usize],
    backup: bool,
) -> Vec<usize> {
    let now = Instant::now();
    peers
        .iter()
        .enumerate()
        .filter(|(index, peer)| {
            !tried.contains(index)
                && !peer.down
                && peer.unix.is_none()
                && !slot_addrs_for_phase(peer, backup).is_empty()
                && peer_available(peers, inner, *index, now, backup)
        })
        .map(|(index, _)| index)
        .collect()
}

pub(super) fn by_weight(peers: &[Peer], eligible: &[usize], hash: u32) -> Option<usize> {
    let total = eligible
        .iter()
        .map(|index| slot_weight_for_phase(&peers[*index], peers[*index].backup))
        .sum::<u32>();
    if total == 0 {
        return None;
    }
    let mut slot = hash % total;
    for index in eligible {
        let weight = slot_weight_for_phase(&peers[*index], peers[*index].backup);
        if slot < weight {
            return Some(*index);
        }
        slot -= weight;
    }
    eligible.last().copied()
}

pub(super) fn consistent_peer(peers: &[Peer], eligible: &[usize], hash: u32) -> Option<usize> {
    let mut points = Vec::new();
    for index in eligible {
        let count = (peers[*index].weight as usize).clamp(1, 32);
        for point in 0..count {
            let mark = crc32(format!("{}#{point}", peer_identity(&peers[*index])).as_bytes());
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

pub(super) fn least_loaded(
    peers: &[Peer],
    eligible: &[usize],
    load: impl Fn(usize) -> u64,
) -> Option<usize> {
    eligible.iter().copied().min_by(|left, right| {
        let left_score = load(*left).saturating_mul(u64::from(peers[*right].weight.max(1)));
        let right_score = load(*right).saturating_mul(u64::from(peers[*left].weight.max(1)));
        left_score.cmp(&right_score).then(left.cmp(right))
    })
}

pub(super) fn least_time_peer(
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

pub(super) fn sample_count(inner: &Inner, index: usize, last_byte: bool) -> u32 {
    if last_byte {
        inner.last_n[index]
    } else {
        inner.header_n[index]
    }
}

pub(super) fn sample_time(inner: &Inner, index: usize, last_byte: bool) -> u64 {
    if last_byte {
        inner.last_us[index]
    } else {
        inner.header_us[index]
    }
}

pub(super) fn random_peer(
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

pub(super) fn weighted_random(
    peers: &[Peer],
    inner: &mut Inner,
    eligible: &[usize],
) -> Option<usize> {
    let roll = xorshift(&mut inner.rng);
    by_weight(peers, eligible, roll)
}

pub(super) fn xorshift(state: &mut u64) -> u32 {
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

pub(super) fn route_material(
    key: &RouteKey,
    client: IpAddr,
    path: &str,
    query: Option<&str>,
    headers: &HeaderMap,
) -> String {
    match key {
        RouteKey::RequestUri => match query {
            Some(query) if !query.is_empty() => format!("{path}?{query}"),
            _ => path.to_string(),
        },
        RouteKey::Uri => path.to_string(),
        RouteKey::RemoteAddr => client.to_string(),
        RouteKey::Arg(name) => query_arg(query, name).unwrap_or_default(),
        RouteKey::Cookie(name) => cookie_value(headers, name).unwrap_or_default(),
    }
}

pub(super) fn hash_material(key: &HashKey, pick: &Pick<'_>) -> String {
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

pub(super) fn query_arg(query: Option<&str>, name: &str) -> Option<String> {
    let query = query?;
    query.split('&').find_map(|pair| {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        (key == name).then(|| value.to_string())
    })
}

pub(super) fn ip_hash(ip: IpAddr) -> u32 {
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

pub(super) fn peer_id(peer: &Peer) -> String {
    if let Some(route) = &peer.route {
        return route.clone();
    }
    format!("{:08x}", crc32(peer_identity(peer).as_bytes()))
}

/// Logical identity of a configured peer, stable across DNS address changes.
fn peer_identity(peer: &Peer) -> String {
    if let Some(unix) = &peer.unix {
        return format!("unix:{}", unix.display());
    }
    match &peer.dynamic {
        Some(dynamic) => match &dynamic.service {
            Some(service) => format!("{} service={service}", dynamic.host),
            None => format!("{}:{}", dynamic.host, dynamic.port),
        },
        None => peer.addr.to_string(),
    }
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

pub(super) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().find_map(|value| {
        let text = value.to_str().ok()?;
        text.split(';').find_map(|part| {
            let (key, raw) = part.trim().split_once('=')?;
            (key == name).then(|| raw.trim().to_string())
        })
    })
}

pub(super) fn sticky_cookie(group: &Group, index: usize) -> Option<HeaderValue> {
    let Sticky::Cookie {
        name,
        max_age,
        domain,
        path,
        httponly,
        secure,
        samesite,
    } = group.sticky.as_ref()?
    else {
        return None;
    };
    let peer = group.peers.get(index)?;
    let mut text = format!("{}={}", name, peer_id(peer));
    if let Some(path) = path {
        text.push_str("; Path=");
        text.push_str(path);
    }
    if let Some(domain) = domain {
        text.push_str("; Domain=");
        text.push_str(domain);
    }
    if let Some(max_age) = max_age {
        text.push_str("; Max-Age=");
        text.push_str(&max_age.to_string());
    }
    if *httponly {
        text.push_str("; HttpOnly");
    }
    if *secure {
        text.push_str("; Secure");
    }
    if let Some(samesite) = samesite {
        text.push_str("; SameSite=");
        text.push_str(samesite);
    }
    HeaderValue::from_str(&text).ok()
}

pub(super) fn blend(current: u64, count: u32, sample: u64) -> u64 {
    if count == 0 {
        sample
    } else {
        current.saturating_mul(3).saturating_add(sample) / 4
    }
}

impl Group {
    pub(super) fn observe(&self, index: usize, header: bool, micros: u64) {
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

    pub(super) fn release_conn(&self, index: usize) {
        let mut inner = lock(&self.inner);
        inner.conns[index] = inner.conns[index].saturating_sub(1);
    }
}

pub(super) fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(|err| err.into_inner())
}
