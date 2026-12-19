//! Independent asynchronous DNS resolver core for DNS-01/DNS-04.
//!
//! The public surface is [`Resolver`], [`ResolverConfig`] and [`ResolveError`].
//! Parser and proxy integration live outside this module. The resolver speaks
//! DNS directly over UDP and TCP: no new dependency is needed.
//!
//! Semantics:
//! * `timeout` is one absolute budget for a top-level [`Resolver::resolve`]
//!   call. UDP, TCP fallback, failover, CNAME follow-up queries and both address
//!   families share that budget. Waiting on another caller's in-flight lookup is
//!   also bounded by the waiter's own deadline.
//! * Nameservers are tried round-robin, then cyclically for failover. SERVFAIL,
//!   other error RCODEs, malformed replies and transport errors move to the
//!   next server while the deadline permits. NOERROR and NXDOMAIN are final.
//! * `ipv6` and `ipv4` both default to true. With both true, A and AAAA are
//!   queried concurrently. A successful family is returned even if the other
//!   family fails; if both fail, the more significant error is returned
//!   (timeout/transport/server, then NXDOMAIN, then NODATA). With one family
//!   disabled, no query of that type is made.
//! * Returned addresses are deduplicated and sorted (IPv4 before IPv6), so the
//!   order is stable. A positive entry's DNS lifetime is the minimum TTL over
//!   the returned records and every CNAME on the path. A TTL of zero is not
//!   cached unless `valid` overrides it.
//! * Negative entries (NXDOMAIN/NODATA) use min(SOA TTL, SOA MINIMUM), falling
//!   back to 60 seconds when no SOA is present, and are capped at one hour.
//! * `valid = Some(d)` overrides the lifetime of both positive and negative
//!   entries. `valid = Some(Duration::ZERO)` disables caching. A zero-capacity
//!   cache also disables caching. Single-flight request coalescing still works.
//! * CNAME chains are followed inside the response and with further queries up
//!   to eight CNAME hops. A longer chain or a loop is `CnameLimit`.
//! * The cache is an async-mutex protected bounded LRU with lazy TTL eviction.
//!   The default capacity is 1024 (A and AAAA entries each occupy one slot).
//!   At most 64 in-flight single-flight tasks are created; beyond that lookups
//!   run inline instead of spawning.

mod wire;

#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use ring::rand::{SecureRandom, SystemRandom};
use thiserror::Error;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{watch, Mutex};
use tokio::time::{timeout_at, Instant};

const DEFAULT_CACHE_CAPACITY: usize = 1024;
const MAX_INFLIGHT_TASKS: usize = 64;
const DEFAULT_NEGATIVE_TTL: Duration = Duration::from_secs(60);
const MAX_NEGATIVE_TTL: Duration = Duration::from_secs(60 * 60);
const MAX_UDP_RESPONSE_LEN: usize = 4096;
const TCP_FALLBACK_HORIZON: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// Configuration for [`Resolver`]. The parser maps nginx's resolver settings
/// onto these fields; port is part of every `SocketAddr`.
#[derive(Debug, Clone)]
pub(crate) struct ResolverConfig {
    /// Nameservers to query. An empty list makes resolution fail with
    /// `NoNameservers`. The order is also the round-robin/failover order.
    pub(crate) nameservers: Vec<SocketAddr>,
    /// Total deadline for one top-level `resolve` call.
    pub(crate) timeout: Duration,
    /// Query AAAA in addition to A. Defaults to true.
    pub(crate) ipv6: bool,
    /// Query A in addition to AAAA. Defaults to true. Added for the nginx
    /// `resolver ... ipv4=off` parser option; disabling both families is not
    /// useful and the parser rejects it.
    pub(crate) ipv4: bool,
    /// Override cache lifetimes for positive and negative entries. Zero means
    /// "do not cache".
    pub(crate) valid: Option<Duration>,
    /// Maximum number of cache entries, including negative entries. Zero
    /// disables caching. Both address families use one entry each.
    pub(crate) cache_capacity: usize,
}

impl ResolverConfig {
    /// The default bound when using [`ResolverConfig::new`].
    pub(crate) const DEFAULT_CACHE_CAPACITY: usize = DEFAULT_CACHE_CAPACITY;

    /// Create a configuration with IPv6 enabled, no TTL override, and the
    /// default bounded cache capacity.
    pub(crate) fn new(nameservers: Vec<SocketAddr>, timeout: Duration) -> Self {
        Self {
            nameservers,
            timeout,
            ipv6: true,
            ipv4: true,
            valid: None,
            cache_capacity: Self::DEFAULT_CACHE_CAPACITY,
        }
    }
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self::new(Vec::new(), Duration::from_secs(30))
    }
}

/// Typed resolver errors. Negative cache entries preserve `NxDomain` and
/// `NoData`; all other variants are returned without negative caching.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub(crate) enum ResolveError {
    #[error("DNS resolution timed out")]
    Timeout,
    #[error("DNS name does not exist")]
    NxDomain,
    #[error("DNS name has no addresses for the requested record type")]
    NoData,
    #[error("DNS server returned SERVFAIL")]
    ServFail,
    #[error("DNS server returned RCODE {0}")]
    Rcode(u8),
    #[error("malformed DNS message: {0}")]
    Format(&'static str),
    #[error("invalid DNS name: {0}")]
    InvalidName(&'static str),
    #[error("no DNS nameservers configured")]
    NoNameservers,
    #[error("DNS CNAME chain exceeds {0} hops or loops")]
    CnameLimit(u8),
    #[error("DNS I/O error ({kind:?}): {message}")]
    Io {
        kind: io::ErrorKind,
        message: String,
    },
}

impl From<io::Error> for ResolveError {
    fn from(error: io::Error) -> Self {
        Self::Io {
            kind: error.kind(),
            message: error.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Qtype {
    A,
    Aaaa,
    Ptr,
    Srv,
}

impl Qtype {
    fn wire(self) -> u16 {
        match self {
            Self::A => wire::QTYPE_A,
            Self::Aaaa => wire::QTYPE_AAAA,
            Self::Ptr => wire::QTYPE_PTR,
            Self::Srv => wire::QTYPE_SRV,
        }
    }
}

/// One SRV answer after CNAME following. Weight 0 is stored as 1, matching
/// nginx. Target `.` is kept as an empty name so the upstream layer can skip
/// the unavailable service record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SrvRecord {
    pub(crate) priority: u16,
    pub(crate) weight: u16,
    pub(crate) port: u16,
    pub(crate) target: String,
}

/// Build the SRV owner name used by nginx `service=`.
///
/// A service without a dot becomes `_service._tcp.hostname`. A service that
/// already contains a dot is prefixed as `service.hostname`.
pub(crate) fn srv_query_name(service: &str, hostname: &str) -> String {
    let host = hostname.strip_suffix('.').unwrap_or(hostname);
    if service.contains('.') {
        format!("{service}.{host}")
    } else {
        format!("_{service}._tcp.{host}")
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct CacheKey {
    name: String,
    qtype: Qtype,
}

type LookupResult = Result<Vec<IpAddr>, ResolveError>;
type FlightSender = watch::Sender<Option<LookupResult>>;
type SrvLookupResult = Result<Vec<SrvRecord>, ResolveError>;
type SrvFlightSender = watch::Sender<Option<SrvLookupResult>>;

struct Flight {
    tx: FlightSender,
}

struct CacheEntry {
    value: LookupResult,
    expires_at: Instant,
    last_used: u64,
}

struct SrvFlight {
    tx: SrvFlightSender,
}

struct SrvCacheEntry {
    value: SrvLookupResult,
    expires_at: Instant,
    last_used: u64,
}

#[derive(Default)]
struct StateInner {
    cache: HashMap<CacheKey, CacheEntry>,
    inflight: HashMap<CacheKey, Flight>,
    srv_cache: HashMap<String, SrvCacheEntry>,
    srv_inflight: HashMap<String, SrvFlight>,
    clock: u64,
}

struct State {
    config: ResolverConfig,
    inner: Mutex<StateInner>,
    next_server: AtomicUsize,
}

struct LookupOutcome {
    result: LookupResult,
    cache_ttl: Option<Duration>,
}

impl LookupOutcome {
    fn uncached(result: LookupResult) -> Self {
        Self {
            result,
            cache_ttl: None,
        }
    }
}

struct SrvLookupOutcome {
    result: SrvLookupResult,
    cache_ttl: Option<Duration>,
}

impl SrvLookupOutcome {
    fn uncached(result: SrvLookupResult) -> Self {
        Self {
            result,
            cache_ttl: None,
        }
    }
}

/// Async DNS resolver with a bounded TTL/LRU cache and single-flight
/// coalescing. Cloning shares the cache and round-robin state.
#[derive(Clone)]
pub(crate) struct Resolver {
    state: Arc<State>,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Resolver")
            .field("config", &self.state.config)
            .finish()
    }
}

impl Resolver {
    pub(crate) fn new(config: ResolverConfig) -> Self {
        Self {
            state: Arc::new(State {
                config,
                inner: Mutex::new(StateInner::default()),
                next_server: AtomicUsize::new(0),
            }),
        }
    }

    /// Resolve `name` to its A and (when enabled) AAAA addresses.
    pub(crate) async fn resolve(&self, name: &str) -> LookupResult {
        let canonical = wire::normalize_name(name).map_err(ResolveError::InvalidName)?;
        if self.state.config.nameservers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }

        let deadline = deadline_after(self.state.config.timeout);
        match (self.state.config.ipv4, self.state.config.ipv6) {
            (true, true) => {
                let a = self.resolve_qtype(&canonical, Qtype::A, deadline);
                let aaaa = self.resolve_qtype(&canonical, Qtype::Aaaa, deadline);
                let (a, aaaa) = tokio::join!(a, aaaa);
                combine_family_results(a, aaaa)
            }
            (true, false) => self.resolve_qtype(&canonical, Qtype::A, deadline).await,
            (false, true) => self.resolve_qtype(&canonical, Qtype::Aaaa, deadline).await,
            (false, false) => Err(ResolveError::NoData),
        }
    }

    /// Resolve `name` to its SRV records. CNAME chains, TTL/negative cache
    /// and single-flight follow the same rules as address lookups.
    pub(crate) async fn resolve_srv(&self, name: &str) -> SrvLookupResult {
        let canonical = wire::normalize_name(name).map_err(ResolveError::InvalidName)?;
        if self.state.config.nameservers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }
        let deadline = deadline_after(self.state.config.timeout);
        self.resolve_srv_name(&canonical, deadline).await
    }

    /// Reverse lookup of `ip`. This path does not cache PTR names and does
    /// not single-flight PTR queries. Forward confirmation uses
    /// [`Resolver::resolve`], which is already cached.
    pub(crate) async fn resolve_ptr(&self, ip: IpAddr) -> Result<Vec<String>, ResolveError> {
        if self.state.config.nameservers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }
        let qname = wire::normalize_name(&ptr_qname(ip)).map_err(ResolveError::InvalidName)?;
        let deadline = deadline_after(self.state.config.timeout);
        fetch_ptr(&self.state, &qname, deadline).await
    }

    /// Effective resolver configuration. Used by the parser/proxy tests and
    /// diagnostics; cloning it does not clone the shared cache.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn config(&self) -> &ResolverConfig {
        &self.state.config
    }

    /// Number of unexpired cache entries (positive and negative).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn cache_len(&self) -> usize {
        let now = Instant::now();
        let mut inner = self.state.inner.lock().await;
        inner.cache.retain(|_, entry| entry.expires_at > now);
        inner.srv_cache.retain(|_, entry| entry.expires_at > now);
        inner.cache.len() + inner.srv_cache.len()
    }

    /// Remove all stored cache entries. In-flight lookups may populate the
    /// cache again when they finish.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) async fn clear(&self) {
        let mut inner = self.state.inner.lock().await;
        inner.cache.clear();
        inner.srv_cache.clear();
    }

    async fn resolve_qtype(&self, name: &str, qtype: Qtype, deadline: Instant) -> LookupResult {
        let key = CacheKey {
            name: name.to_owned(),
            qtype,
        };
        let (receiver, spawn_leader) = {
            let mut inner = self.state.inner.lock().await;
            if let Some(value) = cache_get(&mut inner, &key, Instant::now()) {
                return value;
            }
            if let Some(flight) = inner.inflight.get(&key) {
                (Some(flight.tx.subscribe()), false)
            } else if inner.inflight.len() < MAX_INFLIGHT_TASKS {
                let (tx, rx) = watch::channel::<Option<LookupResult>>(None);
                inner.inflight.insert(key.clone(), Flight { tx });
                (Some(rx), true)
            } else {
                // The single-flight task bound is exhausted. Keep making
                // progress without creating another detached task.
                (None, false)
            }
        };

        if spawn_leader {
            let state = Arc::clone(&self.state);
            let flight_key = key.clone();
            tokio::spawn(async move {
                let outcome =
                    fetch_qtype(&state, &flight_key.name, flight_key.qtype, deadline).await;
                complete_flight(&state, flight_key, outcome).await;
            });
        }

        if let Some(mut receiver) = receiver {
            return wait_for_flight(&mut receiver, deadline).await;
        }

        let outcome = fetch_qtype(&self.state, name, qtype, deadline).await;
        store_inline_outcome(&self.state, key, outcome).await
    }

    async fn resolve_srv_name(&self, name: &str, deadline: Instant) -> SrvLookupResult {
        let (receiver, spawn_leader) = {
            let mut inner = self.state.inner.lock().await;
            if let Some(value) = srv_cache_get(&mut inner, name, Instant::now()) {
                return value;
            }
            if let Some(flight) = inner.srv_inflight.get(name) {
                (Some(flight.tx.subscribe()), false)
            } else if inner.srv_inflight.len() < MAX_INFLIGHT_TASKS {
                let (tx, rx) = watch::channel::<Option<SrvLookupResult>>(None);
                inner.srv_inflight.insert(name.to_owned(), SrvFlight { tx });
                (Some(rx), true)
            } else {
                (None, false)
            }
        };

        if spawn_leader {
            let state = Arc::clone(&self.state);
            let flight_name = name.to_owned();
            tokio::spawn(async move {
                let outcome = fetch_srv(&state, &flight_name, deadline).await;
                complete_srv_flight(&state, flight_name, outcome).await;
            });
        }

        if let Some(mut receiver) = receiver {
            return wait_for_srv_flight(&mut receiver, deadline).await;
        }

        let outcome = fetch_srv(&self.state, name, deadline).await;
        store_inline_srv_outcome(&self.state, name.to_owned(), outcome).await
    }
}

fn combine_family_results(a: LookupResult, aaaa: LookupResult) -> LookupResult {
    let mut addresses = Vec::new();
    let mut errors = Vec::new();
    for result in [a, aaaa] {
        match result {
            Ok(mut found) => addresses.append(&mut found),
            Err(error) => errors.push(error),
        }
    }
    if !addresses.is_empty() {
        addresses.sort();
        addresses.dedup();
        return Ok(addresses);
    }
    let mut chosen = None;
    for error in errors {
        if chosen
            .as_ref()
            .is_none_or(|current| error_priority(&error) > error_priority(current))
        {
            chosen = Some(error);
        }
    }
    Err(chosen.unwrap_or(ResolveError::NoData))
}

fn error_priority(error: &ResolveError) -> u8 {
    match error {
        ResolveError::Timeout => 5,
        ResolveError::Io { .. }
        | ResolveError::Format(_)
        | ResolveError::ServFail
        | ResolveError::Rcode(_)
        | ResolveError::CnameLimit(_)
        | ResolveError::NoNameservers => 4,
        ResolveError::NxDomain => 3,
        ResolveError::NoData => 2,
        ResolveError::InvalidName(_) => 1,
    }
}

async fn wait_for_srv_flight(
    receiver: &mut watch::Receiver<Option<SrvLookupResult>>,
    deadline: Instant,
) -> SrvLookupResult {
    loop {
        let ready = receiver.borrow_and_update().clone();
        if let Some(result) = ready {
            return result;
        }
        match timeout_at(deadline, receiver.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(ResolveError::Format(
                    "DNS lookup task ended without a result",
                ));
            }
            Err(_) => {
                let late = receiver.borrow().clone();
                return late.unwrap_or(Err(ResolveError::Timeout));
            }
        }
    }
}

async fn complete_srv_flight(state: &State, name: String, outcome: SrvLookupOutcome) {
    let mut inner = state.inner.lock().await;
    let flight = inner.srv_inflight.remove(&name);
    if let Some(ttl) = outcome.cache_ttl {
        srv_cache_insert(
            &mut inner,
            state.config.cache_capacity,
            name,
            outcome.result.clone(),
            ttl,
            Instant::now(),
        );
    }
    if let Some(flight) = flight {
        let _ = flight.tx.send(Some(outcome.result));
    }
}

async fn store_inline_srv_outcome(
    state: &State,
    name: String,
    outcome: SrvLookupOutcome,
) -> SrvLookupResult {
    if let Some(ttl) = outcome.cache_ttl {
        let mut inner = state.inner.lock().await;
        srv_cache_insert(
            &mut inner,
            state.config.cache_capacity,
            name,
            outcome.result.clone(),
            ttl,
            Instant::now(),
        );
    }
    outcome.result
}

fn srv_cache_get(inner: &mut StateInner, name: &str, now: Instant) -> Option<SrvLookupResult> {
    if inner
        .srv_cache
        .get(name)
        .is_some_and(|entry| entry.expires_at <= now)
    {
        inner.srv_cache.remove(name);
    }
    if !inner.srv_cache.contains_key(name) {
        return None;
    }
    inner.clock = inner.clock.wrapping_add(1);
    let last_used = inner.clock;
    let entry = inner.srv_cache.get_mut(name)?;
    entry.last_used = last_used;
    Some(entry.value.clone())
}

fn srv_cache_insert(
    inner: &mut StateInner,
    capacity: usize,
    name: String,
    value: SrvLookupResult,
    ttl: Duration,
    now: Instant,
) {
    if capacity == 0 || ttl.is_zero() {
        return;
    }
    let Some(expires_at) = now.checked_add(ttl) else {
        return;
    };
    inner.cache.retain(|_, entry| entry.expires_at > now);
    inner.srv_cache.retain(|_, entry| entry.expires_at > now);
    let occupied = inner.cache.len() + inner.srv_cache.len();
    if !inner.srv_cache.contains_key(&name) && occupied >= capacity {
        let oldest_addr = inner
            .cache
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, entry)| (entry.last_used, CacheEvict::Addr(key.clone())));
        let oldest_srv = inner
            .srv_cache
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, entry)| (entry.last_used, CacheEvict::Srv(key.clone())));
        match (oldest_addr, oldest_srv) {
            (Some((addr_used, CacheEvict::Addr(key))), Some((srv_used, _)))
                if addr_used <= srv_used =>
            {
                inner.cache.remove(&key);
            }
            (_, Some((_, CacheEvict::Srv(key)))) => {
                inner.srv_cache.remove(&key);
            }
            (Some((_, CacheEvict::Addr(key))), None) => {
                inner.cache.remove(&key);
            }
            _ => {}
        }
    }
    inner.clock = inner.clock.wrapping_add(1);
    let last_used = inner.clock;
    inner.srv_cache.insert(
        name,
        SrvCacheEntry {
            value,
            expires_at,
            last_used,
        },
    );
}

enum CacheEvict {
    Addr(CacheKey),
    Srv(String),
}

async fn wait_for_flight(
    receiver: &mut watch::Receiver<Option<LookupResult>>,
    deadline: Instant,
) -> LookupResult {
    loop {
        let ready = receiver.borrow_and_update().clone();
        if let Some(result) = ready {
            return result;
        }
        match timeout_at(deadline, receiver.changed()).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) => {
                return Err(ResolveError::Format(
                    "DNS lookup task ended without a result",
                ));
            }
            Err(_) => {
                // Close the tiny race with a result published at the deadline.
                let late = receiver.borrow().clone();
                return late.unwrap_or(Err(ResolveError::Timeout));
            }
        }
    }
}

async fn complete_flight(state: &State, key: CacheKey, outcome: LookupOutcome) {
    let mut inner = state.inner.lock().await;
    let flight = inner.inflight.remove(&key);
    if let Some(ttl) = outcome.cache_ttl {
        cache_insert(
            &mut inner,
            state.config.cache_capacity,
            key,
            outcome.result.clone(),
            ttl,
            Instant::now(),
        );
    }
    if let Some(flight) = flight {
        let _ = flight.tx.send(Some(outcome.result));
    }
}

async fn store_inline_outcome(
    state: &State,
    key: CacheKey,
    outcome: LookupOutcome,
) -> LookupResult {
    if let Some(ttl) = outcome.cache_ttl {
        let mut inner = state.inner.lock().await;
        cache_insert(
            &mut inner,
            state.config.cache_capacity,
            key,
            outcome.result.clone(),
            ttl,
            Instant::now(),
        );
    }
    outcome.result
}

fn cache_get(inner: &mut StateInner, key: &CacheKey, now: Instant) -> Option<LookupResult> {
    if inner
        .cache
        .get(key)
        .is_some_and(|entry| entry.expires_at <= now)
    {
        inner.cache.remove(key);
    }
    if !inner.cache.contains_key(key) {
        return None;
    }
    inner.clock = inner.clock.wrapping_add(1);
    let last_used = inner.clock;
    let entry = inner.cache.get_mut(key)?;
    entry.last_used = last_used;
    Some(entry.value.clone())
}

fn cache_insert(
    inner: &mut StateInner,
    capacity: usize,
    key: CacheKey,
    value: LookupResult,
    ttl: Duration,
    now: Instant,
) {
    if capacity == 0 || ttl.is_zero() {
        return;
    }
    let Some(expires_at) = now.checked_add(ttl) else {
        // An unrepresentable lifetime is safer to skip than to make immortal.
        return;
    };
    inner.cache.retain(|_, entry| entry.expires_at > now);
    if !inner.cache.contains_key(&key) && inner.cache.len() >= capacity {
        if let Some(oldest) = inner
            .cache
            .iter()
            .min_by_key(|(_, entry)| entry.last_used)
            .map(|(key, _)| key.clone())
        {
            inner.cache.remove(&oldest);
        }
    }
    inner.clock = inner.clock.wrapping_add(1);
    let last_used = inner.clock;
    inner.cache.insert(
        key,
        CacheEntry {
            value,
            expires_at,
            last_used,
        },
    );
}

async fn fetch_qtype(state: &State, qname: &str, qtype: Qtype, deadline: Instant) -> LookupOutcome {
    let mut current = qname.to_owned();
    let mut seen = Vec::with_capacity(usize::from(wire::MAX_CNAME_HOPS) + 1);
    seen.push(current.clone());
    let mut hops: u8 = 0;
    let mut chain_ttl: Option<Duration> = None;

    loop {
        let response = match state.exchange(&current, qtype, deadline).await {
            Ok(response) => response,
            Err(error) => return LookupOutcome::uncached(Err(error)),
        };

        let before_cnames = current.clone();
        if let Err(error) = follow_cnames_in_response(
            &response,
            &mut current,
            &mut hops,
            &mut seen,
            &mut chain_ttl,
        ) {
            return LookupOutcome::uncached(Err(error));
        }
        let followed_cname = current != before_cnames;

        match response.rcode {
            0 => {
                let mut addresses = Vec::new();
                let mut answer_ttl: Option<Duration> = None;
                for record in &response.answers {
                    if record.name != current {
                        continue;
                    }
                    let address = match (&record.data, qtype) {
                        (wire::RecordData::A(ip), Qtype::A) => Some(IpAddr::V4(*ip)),
                        (wire::RecordData::Aaaa(ip), Qtype::Aaaa) => Some(IpAddr::V6(*ip)),
                        _ => None,
                    };
                    if let Some(address) = address {
                        addresses.push(address);
                        answer_ttl =
                            minimum_ttl(answer_ttl, Duration::from_secs(u64::from(record.ttl)));
                    }
                }
                if !addresses.is_empty() {
                    addresses.sort();
                    addresses.dedup();
                    let dns_ttl = minimum_duration(chain_ttl, answer_ttl).unwrap_or_default();
                    let cache_ttl = cache_lifetime(&state.config, Some(dns_ttl));
                    return LookupOutcome {
                        result: Ok(addresses),
                        cache_ttl,
                    };
                }
                if followed_cname {
                    // The response only aliased the name. Ask for the
                    // canonical target and keep the accumulated chain TTL.
                    continue;
                }

                let ttl = negative_ttl(&response, chain_ttl);
                return negative_outcome(&state.config, ResolveError::NoData, ttl);
            }
            3 => {
                let ttl = negative_ttl(&response, chain_ttl);
                return negative_outcome(&state.config, ResolveError::NxDomain, ttl);
            }
            2 => return LookupOutcome::uncached(Err(ResolveError::ServFail)),
            rcode => {
                return LookupOutcome::uncached(Err(ResolveError::Rcode(rcode)));
            }
        }
    }
}

async fn fetch_srv(state: &State, qname: &str, deadline: Instant) -> SrvLookupOutcome {
    let mut current = qname.to_owned();
    let mut seen = Vec::with_capacity(usize::from(wire::MAX_CNAME_HOPS) + 1);
    seen.push(current.clone());
    let mut hops: u8 = 0;
    let mut chain_ttl: Option<Duration> = None;

    loop {
        let response = match state.exchange(&current, Qtype::Srv, deadline).await {
            Ok(response) => response,
            Err(error) => return SrvLookupOutcome::uncached(Err(error)),
        };

        let before_cnames = current.clone();
        if let Err(error) = follow_cnames_in_response(
            &response,
            &mut current,
            &mut hops,
            &mut seen,
            &mut chain_ttl,
        ) {
            return SrvLookupOutcome::uncached(Err(error));
        }
        let followed_cname = current != before_cnames;

        match response.rcode {
            0 => {
                let mut records = Vec::new();
                let mut answer_ttl: Option<Duration> = None;
                for record in &response.answers {
                    if record.name != current {
                        continue;
                    }
                    if let wire::RecordData::Srv {
                        priority,
                        weight,
                        port,
                        target,
                    } = &record.data
                    {
                        let target = if target.is_empty() {
                            String::new()
                        } else {
                            match wire::normalize_name(target) {
                                Ok(name) => name,
                                Err(_) => {
                                    return SrvLookupOutcome::uncached(Err(ResolveError::Format(
                                        "invalid SRV target",
                                    )));
                                }
                            }
                        };
                        records.push(SrvRecord {
                            priority: *priority,
                            weight: if *weight == 0 { 1 } else { *weight },
                            port: *port,
                            target,
                        });
                        answer_ttl =
                            minimum_ttl(answer_ttl, Duration::from_secs(u64::from(record.ttl)));
                    }
                }
                if !records.is_empty() {
                    let dns_ttl = minimum_duration(chain_ttl, answer_ttl).unwrap_or_default();
                    let cache_ttl = cache_lifetime(&state.config, Some(dns_ttl));
                    return SrvLookupOutcome {
                        result: Ok(records),
                        cache_ttl,
                    };
                }
                if followed_cname {
                    continue;
                }

                let ttl = negative_ttl(&response, chain_ttl);
                return SrvLookupOutcome {
                    result: Err(ResolveError::NoData),
                    cache_ttl: cache_lifetime(&state.config, Some(ttl)),
                };
            }
            3 => {
                let ttl = negative_ttl(&response, chain_ttl);
                return SrvLookupOutcome {
                    result: Err(ResolveError::NxDomain),
                    cache_ttl: cache_lifetime(&state.config, Some(ttl)),
                };
            }
            2 => return SrvLookupOutcome::uncached(Err(ResolveError::ServFail)),
            rcode => return SrvLookupOutcome::uncached(Err(ResolveError::Rcode(rcode))),
        }
    }
}

fn ptr_qname(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            format!(
                "{}.{}.{}.{}.in-addr.arpa",
                octets[3], octets[2], octets[1], octets[0]
            )
        }
        IpAddr::V6(ip) => {
            let mut name = String::with_capacity(72);
            for byte in ip.octets().into_iter().rev() {
                let low = byte & 0x0f;
                let high = byte >> 4;
                name.push(hex_nibble(low));
                name.push('.');
                name.push(hex_nibble(high));
                name.push('.');
            }
            name.push_str("ip6.arpa");
            name
        }
    }
}

fn hex_nibble(nibble: u8) -> char {
    b"0123456789abcdef"[usize::from(nibble)] as char
}

async fn fetch_ptr(
    state: &State,
    qname: &str,
    deadline: Instant,
) -> Result<Vec<String>, ResolveError> {
    let mut current = qname.to_owned();
    let mut seen = Vec::with_capacity(usize::from(wire::MAX_CNAME_HOPS) + 1);
    seen.push(current.clone());
    let mut hops: u8 = 0;
    let mut chain_ttl: Option<Duration> = None;

    loop {
        let response = state.exchange(&current, Qtype::Ptr, deadline).await?;
        let before_cnames = current.clone();
        follow_cnames_in_response(
            &response,
            &mut current,
            &mut hops,
            &mut seen,
            &mut chain_ttl,
        )?;
        let followed_cname = current != before_cnames;

        match response.rcode {
            0 => {
                let mut names = Vec::new();
                for record in &response.answers {
                    if record.name != current {
                        continue;
                    }
                    if let wire::RecordData::Ptr(name) = &record.data {
                        let stripped = name.strip_suffix('.').unwrap_or(name.as_str());
                        if !stripped.is_empty() {
                            names.push(stripped.to_string());
                        }
                    }
                }
                if !names.is_empty() {
                    return Ok(names);
                }
                if followed_cname {
                    continue;
                }
                return Err(ResolveError::NoData);
            }
            3 => return Err(ResolveError::NxDomain),
            2 => return Err(ResolveError::ServFail),
            rcode => return Err(ResolveError::Rcode(rcode)),
        }
    }
}

fn follow_cnames_in_response(
    response: &wire::Response,
    current: &mut String,
    hops: &mut u8,
    seen: &mut Vec<String>,
    chain_ttl: &mut Option<Duration>,
) -> Result<(), ResolveError> {
    loop {
        let next = response.answers.iter().find_map(|record| {
            if record.name != *current {
                return None;
            }
            match &record.data {
                wire::RecordData::Cname(target) => Some((target.clone(), record.ttl)),
                _ => None,
            }
        });
        let Some((target, ttl)) = next else {
            return Ok(());
        };
        if *hops >= wire::MAX_CNAME_HOPS {
            return Err(ResolveError::CnameLimit(wire::MAX_CNAME_HOPS));
        }
        let target = wire::normalize_name(&target)
            .map_err(|_| ResolveError::Format("invalid CNAME target"))?;
        *chain_ttl = minimum_ttl(*chain_ttl, Duration::from_secs(u64::from(ttl)));
        if seen.iter().any(|name| name == &target) {
            return Err(ResolveError::CnameLimit(wire::MAX_CNAME_HOPS));
        }
        *hops += 1;
        seen.push(target.clone());
        *current = target;
    }
}

fn minimum_ttl(current: Option<Duration>, candidate: Duration) -> Option<Duration> {
    Some(current.map_or(candidate, |current| current.min(candidate)))
}

fn minimum_duration(left: Option<Duration>, right: Option<Duration>) -> Option<Duration> {
    match (left, right) {
        (Some(left), Some(right)) => Some(left.min(right)),
        (Some(value), None) | (None, Some(value)) => Some(value),
        (None, None) => None,
    }
}

fn cache_lifetime(config: &ResolverConfig, dns_ttl: Option<Duration>) -> Option<Duration> {
    if config.cache_capacity == 0 {
        return None;
    }
    let lifetime = match config.valid {
        Some(valid) => valid,
        None => dns_ttl?,
    };
    (!lifetime.is_zero()).then_some(lifetime)
}

fn negative_outcome(
    config: &ResolverConfig,
    error: ResolveError,
    dns_ttl: Duration,
) -> LookupOutcome {
    LookupOutcome {
        result: Err(error),
        cache_ttl: cache_lifetime(config, Some(dns_ttl)),
    }
}

fn negative_ttl(response: &wire::Response, chain_ttl: Option<Duration>) -> Duration {
    let soa_ttl = response.authorities.iter().find_map(|record| {
        if let wire::RecordData::Soa { minimum } = record.data {
            Some(Duration::from_secs(u64::from(record.ttl.min(minimum))))
        } else {
            None
        }
    });
    let ttl = soa_ttl
        .unwrap_or(DEFAULT_NEGATIVE_TTL)
        .min(MAX_NEGATIVE_TTL);
    chain_ttl.map_or(ttl, |chain| chain.min(ttl))
}

impl State {
    async fn exchange(
        &self,
        qname: &str,
        qtype: Qtype,
        deadline: Instant,
    ) -> Result<wire::Response, ResolveError> {
        let nameservers = &self.config.nameservers;
        if nameservers.is_empty() {
            return Err(ResolveError::NoNameservers);
        }
        let start = self.next_server.fetch_add(1, Ordering::Relaxed) % nameservers.len();
        let mut last_error = None;

        for offset in 0..nameservers.len() {
            if Instant::now() >= deadline {
                return Err(last_error.unwrap_or(ResolveError::Timeout));
            }
            let server = nameservers[(start + offset) % nameservers.len()];
            match self.exchange_server(server, qname, qtype, deadline).await {
                Ok(response) => match response.rcode {
                    0 | 3 => return Ok(response),
                    2 => last_error = Some(ResolveError::ServFail),
                    rcode => last_error = Some(ResolveError::Rcode(rcode)),
                },
                Err(error) => {
                    let timed_out = matches!(error, ResolveError::Timeout);
                    last_error = Some(error);
                    if timed_out && Instant::now() >= deadline {
                        break;
                    }
                }
            }
        }

        Err(last_error.unwrap_or(ResolveError::Timeout))
    }

    async fn exchange_server(
        &self,
        server: SocketAddr,
        qname: &str,
        qtype: Qtype,
        deadline: Instant,
    ) -> Result<wire::Response, ResolveError> {
        let query_id = random_query_id()?;
        let query = wire::encode_query(qname, qtype.wire(), query_id);

        let mut udp_buffer = [0u8; MAX_UDP_RESPONSE_LEN];
        let udp_result = timeout_at(deadline, async {
            let bind_ip = if server.is_ipv4() {
                IpAddr::V4(Ipv4Addr::UNSPECIFIED)
            } else {
                IpAddr::V6(Ipv6Addr::UNSPECIFIED)
            };
            let socket = UdpSocket::bind(SocketAddr::new(bind_ip, 0)).await?;
            socket.connect(server).await?;
            socket.send(&query).await?;
            loop {
                let received = socket.recv(&mut udp_buffer).await?;
                if received < 12 {
                    continue;
                }
                let reply_id = u16::from_be_bytes([udp_buffer[0], udp_buffer[1]]);
                if reply_id != query_id {
                    continue;
                }
                let flags = u16::from_be_bytes([udp_buffer[2], udp_buffer[3]]);
                if flags & 0x8000 == 0 {
                    continue;
                }
                if flags & 0x0200 != 0 {
                    // TC: ask the same server over TCP using the same query.
                    return Ok::<Option<wire::Response>, ResolveError>(None);
                }
                let response =
                    wire::parse_response(&udp_buffer[..received], query_id, qname, qtype.wire())
                        .map_err(ResolveError::Format)?;
                return Ok(Some(response));
            }
        })
        .await;

        let udp_response = match udp_result {
            Ok(result) => result?,
            Err(_) => return Err(ResolveError::Timeout),
        };
        let Some(response) = udp_response else {
            return self
                .exchange_tcp(server, &query, query_id, qname, qtype, deadline)
                .await;
        };
        Ok(response)
    }

    async fn exchange_tcp(
        &self,
        server: SocketAddr,
        query: &[u8],
        query_id: u16,
        qname: &str,
        qtype: Qtype,
        deadline: Instant,
    ) -> Result<wire::Response, ResolveError> {
        let tcp_result = timeout_at(deadline, async {
            let mut stream = TcpStream::connect(server).await?;
            let query_len = u16::try_from(query.len())
                .map_err(|_| ResolveError::Format("DNS query is too large for TCP"))?;
            stream.write_all(&query_len.to_be_bytes()).await?;
            stream.write_all(query).await?;
            stream.flush().await?;

            let mut length_bytes = [0u8; 2];
            stream.read_exact(&mut length_bytes).await?;
            let response_len = usize::from(u16::from_be_bytes(length_bytes));
            if response_len < 12 {
                return Err(ResolveError::Format(
                    "TCP DNS response is shorter than a header",
                ));
            }
            let mut response_bytes = vec![0u8; response_len];
            stream.read_exact(&mut response_bytes).await?;
            let response = wire::parse_response(&response_bytes, query_id, qname, qtype.wire())
                .map_err(ResolveError::Format)?;
            Ok::<wire::Response, ResolveError>(response)
        })
        .await;

        match tcp_result {
            Ok(result) => result,
            Err(_) => Err(ResolveError::Timeout),
        }
    }
}

fn deadline_after(timeout: Duration) -> Instant {
    let now = Instant::now();
    now.checked_add(timeout)
        .unwrap_or_else(|| now + TCP_FALLBACK_HORIZON)
}

fn random_query_id() -> Result<u16, ResolveError> {
    let mut bytes = [0u8; 2];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|error| ResolveError::Io {
            kind: io::ErrorKind::Other,
            message: format!("failed to generate DNS transaction ID: {error:?}"),
        })?;
    Ok(u16::from_be_bytes(bytes))
}
