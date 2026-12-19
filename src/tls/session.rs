//! Сессии серверного TLS: TTL-хранилище stateful-сессий, shared-зоны по отпечатку политики, tickets.

use super::*;

#[derive(Debug)]
pub(super) struct NoTickets;

impl ProducesTickets for NoTickets {
    fn enabled(&self) -> bool {
        false
    }

    fn lifetime(&self) -> u32 {
        0
    }

    fn encrypt(&self, _plain: &[u8]) -> Option<Vec<u8>> {
        None
    }

    fn decrypt(&self, _cipher: &[u8]) -> Option<Vec<u8>> {
        None
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum CacheCapacity {
    Count(usize),
    Bytes(usize),
}

#[derive(Debug)]
pub(super) struct SessionEntry {
    value: Vec<u8>,
    expires: Instant,
    order: u64,
}

#[derive(Debug, Default)]
pub(super) struct TtlCache {
    entries: HashMap<Vec<u8>, SessionEntry>,
    order: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
    next_order: u64,
}

/// Bounded in-memory stateful cache для rustls `StoresServerSessions` с TTL.
/// Бюджет `shared` считается по реальным размерам ключа и значения rustls, а
/// не по размеру объектов OpenSSL.
pub(super) struct TtlSessionStore {
    capacity: CacheCapacity,
    ttl: Duration,
    cache: Mutex<TtlCache>,
    now: Arc<dyn Fn() -> Instant + Send + Sync>,
}

impl std::fmt::Debug for TtlSessionStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TtlSessionStore")
            .field("capacity", &self.capacity)
            .field("ttl", &self.ttl)
            .finish()
    }
}

impl TtlSessionStore {
    fn new_count(max: usize, ttl: Duration) -> Self {
        Self::with_clock(CacheCapacity::Count(max), ttl, Arc::new(Instant::now))
    }

    fn new_bytes(max: usize, ttl: Duration) -> Self {
        Self::with_clock(CacheCapacity::Bytes(max), ttl, Arc::new(Instant::now))
    }

    pub(super) fn with_clock(
        capacity: CacheCapacity,
        ttl: Duration,
        now: Arc<dyn Fn() -> Instant + Send + Sync>,
    ) -> Self {
        Self {
            capacity,
            ttl,
            cache: Mutex::new(TtlCache::default()),
            now,
        }
    }

    fn remove_entry(cache: &mut TtlCache, key: &[u8]) -> Option<SessionEntry> {
        let entry = cache.entries.remove(key)?;
        cache.order.remove(&entry.order);
        cache.bytes = cache
            .bytes
            .saturating_sub(key.len().saturating_add(entry.value.len()));
        Some(entry)
    }

    fn purge_expired(cache: &mut TtlCache, now: Instant) {
        let expired: Vec<Vec<u8>> = cache
            .entries
            .iter()
            .filter(|(_, entry)| entry.expires <= now)
            .map(|(key, _)| key.clone())
            .collect();
        for key in expired {
            Self::remove_entry(cache, &key);
        }
    }
}

impl StoresServerSessions for TtlSessionStore {
    fn put(&self, key: Vec<u8>, value: Vec<u8>) -> bool {
        let now = (self.now)();
        let mut cache = self.cache.lock().unwrap_or_else(|err| err.into_inner());
        Self::purge_expired(&mut cache, now);
        let size = key.len().saturating_add(value.len());
        match self.capacity {
            CacheCapacity::Count(0) | CacheCapacity::Bytes(0) => return false,
            CacheCapacity::Bytes(limit) if size > limit => return false,
            _ => {}
        }
        Self::remove_entry(&mut cache, &key);
        loop {
            let fits = match self.capacity {
                CacheCapacity::Count(limit) => cache.entries.len() < limit,
                CacheCapacity::Bytes(limit) => cache.bytes.saturating_add(size) <= limit,
            };
            if fits {
                break;
            }
            let Some((_, oldest)) = cache.order.pop_first() else {
                break;
            };
            if let Some(entry) = cache.entries.remove(&oldest) {
                cache.bytes = cache
                    .bytes
                    .saturating_sub(oldest.len().saturating_add(entry.value.len()));
            }
        }
        let order = cache.next_order;
        cache.next_order = cache.next_order.saturating_add(1);
        cache.bytes = cache.bytes.saturating_add(size);
        cache.order.insert(order, key.clone());
        cache.entries.insert(
            key,
            SessionEntry {
                value,
                expires: now + self.ttl,
                order,
            },
        );
        true
    }

    fn get(&self, key: &[u8]) -> Option<Vec<u8>> {
        let now = (self.now)();
        let mut cache = self.cache.lock().unwrap_or_else(|err| err.into_inner());
        if cache
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires <= now)
        {
            Self::remove_entry(&mut cache, key);
            return None;
        }
        cache.entries.get(key).map(|entry| entry.value.clone())
    }

    fn take(&self, key: &[u8]) -> Option<Vec<u8>> {
        let now = (self.now)();
        let mut cache = self.cache.lock().unwrap_or_else(|err| err.into_inner());
        if cache
            .entries
            .get(key)
            .is_some_and(|entry| entry.expires <= now)
        {
            Self::remove_entry(&mut cache, key);
            return None;
        }
        Self::remove_entry(&mut cache, key).map(|entry| entry.value)
    }

    fn can_cache(&self) -> bool {
        !matches!(
            self.capacity,
            CacheCapacity::Count(0) | CacheCapacity::Bytes(0)
        )
    }
}

pub(super) fn hash_field(ctx: &mut ring::digest::Context, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u64).to_le_bytes());
    ctx.update(bytes);
}

/// Отпечаток полной серверной TLS-политики для изоляции shared-хранилища
/// сессий. Включает версии, ciphers/curves, клиентский verifier (CA/CRL/
/// optional), сертификаты/ключи и ALPN.
pub(super) fn policy_fingerprint(request: &TlsRequest) -> Result<String, String> {
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    hash_field(&mut ctx, b"nginr-server-tls-policy-v1");
    hash_field(
        &mut ctx,
        &[
            request.tls12 as u8,
            request.tls13 as u8,
            request.http2 as u8,
            request.prefer_server_ciphers as u8,
        ],
    );
    hash_field(
        &mut ctx,
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{:?}|{:?}",
            request.verify_client,
            request.ocsp,
            request.ocsp_responder,
            request.ocsp_cache,
            request.ciphers,
            request.curves,
            request.sessions
        )
        .as_bytes(),
    );
    match &request.alpn {
        Some(protocols) => {
            hash_field(&mut ctx, &[1]);
            hash_field(&mut ctx, &(protocols.len() as u64).to_le_bytes());
            for protocol in protocols {
                hash_field(&mut ctx, protocol);
            }
        }
        None => hash_field(&mut ctx, &[0]),
    }
    for (name, path) in [
        ("ssl_client_certificate", &request.client_ca),
        ("ssl_trusted_certificate", &request.trusted_ca),
        ("ssl_crl", &request.crl),
    ] {
        match path {
            Some(path) => {
                hash_field(&mut ctx, &[1]);
                hash_field(&mut ctx, read_limited(path, name)?.as_slice());
            }
            None => hash_field(&mut ctx, &[0]),
        }
    }
    for identity in &request.identities {
        hash_field(&mut ctx, identity.cert.to_string_lossy().as_bytes());
        hash_field(
            &mut ctx,
            read_limited(&identity.cert, "ssl_certificate")?.as_slice(),
        );
        hash_field(
            &mut ctx,
            read_limited(&identity.key, "ssl_certificate_key")?.as_slice(),
        );
        hash_field(&mut ctx, &[identity.default as u8]);
        for name in &identity.names {
            hash_field(&mut ctx, name.as_bytes());
        }
    }
    let digest = ctx.finish();
    let mut out = String::with_capacity(64);
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for byte in digest.as_ref() {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    Ok(out)
}

pub(super) fn shared_session_store(
    name: &str,
    bytes: usize,
    ttl: Duration,
    request: &TlsRequest,
    warnings: &mut Vec<String>,
) -> Result<Arc<dyn StoresServerSessions>, String> {
    // У ACME нет статического сертификата в запросе, поэтому отпечатать
    // будущую личность нельзя. Не смешиваем такой listener с другими.
    if request.identities.is_empty() {
        warnings.push(format!(
            "ssl_session_cache shared:{name}: слушатель с ACME-сертификатом использует отдельное хранилище"
        ));
        return Ok(Arc::new(TtlSessionStore::new_bytes(bytes, ttl)));
    }
    let fingerprint = policy_fingerprint(request)?;
    static ZONES: OnceLock<Mutex<HashMap<String, Weak<TtlSessionStore>>>> = OnceLock::new();
    static NAMES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();
    let mut names = NAMES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|err| err.into_inner());
    if let Some(previous) = names.insert(name.to_string(), fingerprint.clone()) {
        if previous != fingerprint {
            warnings.push(format!(
                "ssl_session_cache shared:{name}: имя уже используется с другой TLS-политикой; хранилища не смешиваются"
            ));
        }
    }
    drop(names);
    let key = format!("{name}\0{fingerprint}");
    let zones = ZONES.get_or_init(|| Mutex::new(HashMap::new()));
    let mut zones = zones.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(store) = zones.get(&key).and_then(Weak::upgrade) {
        let store: Arc<dyn StoresServerSessions> = store;
        return Ok(store);
    }
    let store = Arc::new(TtlSessionStore::new_bytes(bytes, ttl));
    zones.insert(key, Arc::downgrade(&store));
    let store: Arc<dyn StoresServerSessions> = store;
    Ok(store)
}

pub(super) fn apply_sessions(
    config: &mut ServerConfig,
    request: &TlsRequest,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let sessions = &request.sessions;
    let cache_off = matches!(sessions.cache, Some(SessionCacheConfig::Off));
    let stateful_off = matches!(
        sessions.cache,
        Some(SessionCacheConfig::Off) | Some(SessionCacheConfig::None)
    );
    if cache_off && sessions.tickets == Some(true) {
        return Err("ssl_session_cache off несовместим с ssl_session_tickets on".into());
    }
    if stateful_off && sessions.timeout.is_some() {
        return Err("ssl_session_timeout несовместим с ssl_session_cache off|none".into());
    }
    let ttl = sessions.timeout.unwrap_or(Duration::from_secs(300));
    let storage: Option<Arc<dyn StoresServerSessions>> = match &sessions.cache {
        Some(SessionCacheConfig::Off) | Some(SessionCacheConfig::None) => {
            Some(Arc::new(rustls::server::NoServerSessionStorage {}))
        }
        Some(SessionCacheConfig::Builtin(max)) => {
            Some(Arc::new(TtlSessionStore::new_count(*max, ttl)))
        }
        Some(SessionCacheConfig::Shared { name, bytes }) => {
            warnings.push(format!(
                "ssl_session_cache shared:{name}: размер — бюджет фактических байтов записей rustls (ключ+значение), не размер OpenSSL-кэша"
            ));
            Some(shared_session_store(name, *bytes, ttl, request, warnings)?)
        }
        // Явный timeout без ssl_session_cache переводит стандартные 256
        // записей rustls на TTL-хранилище.
        None => sessions.timeout.map(|ttl| {
            Arc::new(TtlSessionStore::new_count(256, ttl)) as Arc<dyn StoresServerSessions>
        }),
    };
    if let Some(storage) = storage {
        config.session_storage = storage;
    }
    match sessions.tickets {
        Some(true) => {
            config.ticketer = rustls::crypto::ring::Ticketer::new().map_err(|_| {
                "ssl_session_tickets on: не удалось создать ring Ticketer".to_string()
            })?;
            if sessions.timeout.is_some() {
                warnings.push(
                    "ssl_session_timeout ограничивает stateful-кэш, но не stateless TLS tickets (ring Ticketer: 12h)"
                        .into(),
                );
            }
        }
        Some(false) => {
            config.ticketer = Arc::new(NoTickets);
            config.send_tls13_tickets = 0;
        }
        None => {
            if cache_off {
                config.ticketer = Arc::new(NoTickets);
                config.send_tls13_tickets = 0;
            }
        }
    }
    if cache_off {
        config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    }
    Ok(())
}
