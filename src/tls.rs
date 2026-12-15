use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{
    CertificateDer, CertificateRevocationListDer, PrivateKeyDer, ServerName, UnixTime,
};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{
    ClientHello, ProducesTickets, ResolvesServerCert, StoresServerSessions, WebPkiClientVerifier,
};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{
    CipherSuite, DigitallySignedStruct, NamedGroup, RootCertStore, ServerConfig, SignatureScheme,
    SupportedProtocolVersion,
};

/// `ssl_verify_client` в объёме rustls/webpki. `optional_no_ca` сознательно
/// отсутствует: он требует отдельного verifier и канала личности в приложение.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ClientVerify {
    Off,
    On,
    Optional,
}

/// Разобранный `ssl_ciphers`: точные TLS1.2-наборы в порядке из конфигурации и
/// известные DHE-токены, которые ring не исполняет (они дают WARN в TlsSetup).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CipherPolicy {
    pub(crate) suites: Vec<CipherSuite>,
    pub(crate) skipped_dhe: Vec<&'static str>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Curve {
    X25519,
    P256,
    P384,
}

#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum CurveChoice {
    #[default]
    Auto,
    Selected(Vec<Curve>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum SessionCacheConfig {
    /// Не хранить stateful-сессии и не выдавать tickets.
    Off,
    /// Отключить только stateful-хранилище.
    None,
    Builtin(usize),
    Shared {
        name: String,
        bytes: usize,
    },
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct SessionSettings {
    pub(crate) cache: Option<SessionCacheConfig>,
    pub(crate) timeout: Option<Duration>,
    pub(crate) tickets: Option<bool>,
}

#[derive(Clone)]
pub struct TlsSetup {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) slots: Arc<CertSlots>,
    /// Для этого listener настроена проверка клиентского сертификата.
    pub(crate) client_auth: bool,
    /// Один verifier на TCP и QUIC: оба протокола запрашивают и проверяют
    /// клиентский сертификат одинаково.
    pub(crate) client_verifier: Option<Arc<dyn ClientCertVerifier>>,
    /// Ring provider после применения `ssl_ciphers` и `ssl_ecdh_curve`.
    /// Его же получает QUIC, поэтому ограничения одинаковы для TCP и HTTP/3.
    pub(crate) provider: Arc<CryptoProvider>,
    pub(crate) session_storage: Arc<dyn StoresServerSessions>,
    pub(crate) ticketer: Arc<dyn ProducesTickets>,
    pub(crate) send_tls13_tickets: usize,
    pub(crate) ignore_client_order: bool,
    /// WARN, порождённые эффективной TLS-политикой (DHE, shared-кэш, ...).
    pub(crate) warnings: Vec<String>,
}

impl std::fmt::Debug for TlsSetup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("tls")
    }
}

pub(crate) struct CertSlots {
    keys: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    fallback: Mutex<Option<Arc<CertifiedKey>>>,
}

impl CertSlots {
    fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            fallback: Mutex::new(None),
        }
    }

    pub(crate) fn install(&self, names: &[String], key: Arc<CertifiedKey>, default: bool) {
        let mut keys = self.keys.lock().unwrap_or_else(|err| err.into_inner());
        for name in names {
            if !name.is_empty() {
                keys.insert(name.to_ascii_lowercase(), Arc::clone(&key));
            }
        }
        if default || keys.len() == 1 {
            *self.fallback.lock().unwrap_or_else(|err| err.into_inner()) = Some(key);
        }
    }
}

const MAX_PEM_BYTES: u64 = 1024 * 1024;

pub(crate) struct Identity {
    pub names: Vec<String>,
    pub default: bool,
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
}

pub(crate) struct TlsRequest {
    pub identities: Vec<Identity>,
    pub tls12: bool,
    pub tls13: bool,
    pub client_ca: Option<std::path::PathBuf>,
    /// Дополнительные корни для проверки клиентской цепочки; CA hints
    /// по-прежнему берутся только из `client_ca`.
    pub trusted_ca: Option<std::path::PathBuf>,
    pub verify_client: ClientVerify,
    /// PEM-список или одиночный DER CRL.
    pub crl: Option<std::path::PathBuf>,
    pub http2: bool,
    pub ciphers: Option<CipherPolicy>,
    pub prefer_server_ciphers: bool,
    pub curves: CurveChoice,
    pub sessions: SessionSettings,
}

#[cfg(test)]
impl TlsRequest {
    /// Запрос с поведением rustls по умолчанию (используется как база для
    /// `build_waiting` и тестов). `client_ca` включает прежний обязательный mTLS.
    pub(crate) fn new(tls12: bool, tls13: bool, client_ca: Option<PathBuf>, http2: bool) -> Self {
        let verify_client = if client_ca.is_some() {
            ClientVerify::On
        } else {
            ClientVerify::Off
        };
        Self {
            identities: Vec::new(),
            tls12,
            tls13,
            client_ca,
            trusted_ca: None,
            verify_client,
            crl: None,
            http2,
            ciphers: None,
            prefer_server_ciphers: false,
            curves: CurveChoice::Auto,
            sessions: SessionSettings::default(),
        }
    }
}

#[allow(deprecated)]
pub(crate) fn ring_provider() -> Arc<CryptoProvider> {
    // ring без постквантовых групп: aws-lc на Windows здесь не собираем.
    Arc::new(rustls::crypto::ring::default_provider())
}

pub(crate) fn build(request: TlsRequest) -> Result<TlsSetup, String> {
    if request.identities.is_empty() {
        return Err("ssl без сертификата".into());
    }
    let slots = Arc::new(CertSlots::new());
    for identity in &request.identities {
        let certified = Arc::new(certified_key(&identity.cert, &identity.key)?);
        slots.install(&identity.names, certified, identity.default);
    }
    finish(slots, request)
}

/// Сборка TLS-политики без сертификатов: их позже установит ACME.
pub(crate) fn build_without_identities(request: TlsRequest) -> Result<TlsSetup, String> {
    finish(Arc::new(CertSlots::new()), request)
}

/// Прежний API для ACME/тестов: эквивалентен `TlsRequest::new` без новых
/// директив.
#[cfg(test)]
pub(crate) fn build_waiting(
    tls12: bool,
    tls13: bool,
    client_ca: Option<&Path>,
    http2: bool,
) -> Result<TlsSetup, String> {
    finish(
        Arc::new(CertSlots::new()),
        TlsRequest::new(tls12, tls13, client_ca.map(Path::to_path_buf), http2),
    )
}

/// rustls только с TLSv1.3 и ALPN `h3`. Тот же набор сертификатов, что у TCP.
pub(crate) fn quic_rustls(setup: &TlsSetup) -> Result<ServerConfig, String> {
    let builder = ServerConfig::builder_with_provider(Arc::clone(&setup.provider))
        .with_protocol_versions(&[&TLS13])
        .map_err(|_| "HTTP/3 требует TLSv1.3".to_string())?;
    let builder = match &setup.client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(Arc::clone(verifier)),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(NamedCerts {
        slots: Arc::clone(&setup.slots),
    }));
    config.alpn_protocols = vec![b"h3".to_vec()];
    config.max_early_data_size = 0;
    config.ignore_client_order = setup.ignore_client_order;
    config.session_storage = Arc::clone(&setup.session_storage);
    config.ticketer = Arc::clone(&setup.ticketer);
    config.send_tls13_tickets = setup.send_tls13_tickets;
    Ok(config)
}

/// Безопасная метка версии TLS для атрибутов спанов. Не печатает ошибки,
/// сертификаты или другие данные рукопожатия.
pub(crate) fn version_name(version: Option<rustls::ProtocolVersion>) -> &'static str {
    match version {
        Some(rustls::ProtocolVersion::TLSv1_2) => "TLSv1.2",
        Some(rustls::ProtocolVersion::TLSv1_3) => "TLSv1.3",
        _ => "unknown",
    }
}

/// ALPN только из короткого allowlist; произвольные байты сервера не попадают
/// в атрибуты.
pub(crate) fn alpn_name(protocol: Option<&[u8]>) -> &'static str {
    match protocol {
        Some(b"h2") => "h2",
        Some(b"http/1.1") => "http/1.1",
        Some(b"h3") => "h3",
        Some(_) => "other",
        None => "none",
    }
}

fn finish(slots: Arc<CertSlots>, request: TlsRequest) -> Result<TlsSetup, String> {
    let versions: &[&SupportedProtocolVersion] = match (request.tls12, request.tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("ssl_protocols пуст".into()),
    };
    let provider = server_provider(&request)?;
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|_| "ssl_protocols не поддерживаются".to_string())?;
    let client_verifier = build_client_verifier(&request, Arc::clone(&provider))?;
    let builder = match &client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(Arc::clone(verifier)),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(NamedCerts {
        slots: Arc::clone(&slots),
    }));
    config.alpn_protocols = if request.http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    config.ignore_client_order = request.prefer_server_ciphers;
    let mut warnings = Vec::new();
    if let Some(ciphers) = &request.ciphers {
        for name in &ciphers.skipped_dhe {
            warnings.push(format!(
                "ssl_ciphers: {name} не поддерживается (DHE отсутствует в ring) и пропущен"
            ));
        }
    }
    apply_sessions(&mut config, &request, &mut warnings)?;
    let session_storage = Arc::clone(&config.session_storage);
    let ticketer = Arc::clone(&config.ticketer);
    let send_tls13_tickets = config.send_tls13_tickets;
    let ignore_client_order = config.ignore_client_order;
    let client_auth = client_verifier.is_some();
    Ok(TlsSetup {
        config: Arc::new(config),
        slots,
        client_auth,
        client_verifier,
        provider,
        session_storage,
        ticketer,
        send_tls13_tickets,
        ignore_client_order,
        warnings,
    })
}

fn server_provider(request: &TlsRequest) -> Result<Arc<CryptoProvider>, String> {
    let default = ring_provider();
    let mut provider = (*default).clone();
    if let Some(policy) = &request.ciphers {
        let mut suites: Vec<_> = default
            .cipher_suites
            .iter()
            .filter(|suite| suite.version() == &TLS13)
            .copied()
            .collect();
        for wanted in &policy.suites {
            let found = default
                .cipher_suites
                .iter()
                .find(|suite| suite.suite() == *wanted && suite.version() == &TLS12)
                .copied()
                .ok_or_else(|| format!("ssl_ciphers: {wanted:?} отсутствует в ring"))?;
            if !suites.contains(&found) {
                suites.push(found);
            }
        }
        if suites.iter().all(|suite| suite.version() != &TLS12) {
            return Err("ssl_ciphers не оставил ни одного TLS1.2-набора".into());
        }
        provider.cipher_suites = suites;
    }
    if let CurveChoice::Selected(curves) = &request.curves {
        let wanted = |group: &rustls::NamedGroup| match group {
            NamedGroup::X25519 => curves.contains(&Curve::X25519),
            NamedGroup::secp256r1 => curves.contains(&Curve::P256),
            NamedGroup::secp384r1 => curves.contains(&Curve::P384),
            _ => false,
        };
        let groups: Vec<_> = rustls::crypto::ring::DEFAULT_KX_GROUPS
            .iter()
            .copied()
            .filter(|group| wanted(&group.name()))
            .collect();
        if groups.is_empty() {
            return Err("ssl_ecdh_curve не оставил ни одной группы".into());
        }
        provider.kx_groups = groups;
    }
    Ok(Arc::new(provider))
}

fn build_client_verifier(
    request: &TlsRequest,
    provider: Arc<CryptoProvider>,
) -> Result<Option<Arc<dyn ClientCertVerifier>>, String> {
    let verify = request.verify_client;
    if verify == ClientVerify::Off {
        if request.trusted_ca.is_some() {
            return Err("ssl_trusted_certificate без ssl_verify_client on|optional".into());
        }
        if request.client_ca.is_some() {
            return Err("ssl_client_certificate без ssl_verify_client on|optional".into());
        }
        if request.crl.is_some() {
            return Err("ssl_crl без ssl_verify_client on|optional".into());
        }
        return Ok(None);
    }
    let ca_roots = match &request.client_ca {
        Some(path) => Some(client_roots(path)?),
        None => None,
    };
    let trusted_roots = match &request.trusted_ca {
        Some(path) => Some(client_roots_named(path, "ssl_trusted_certificate")?),
        None => None,
    };
    let mut roots = RootCertStore::empty();
    if let Some(ca) = &ca_roots {
        roots.extend(ca.roots.iter().cloned());
    }
    if let Some(trusted) = &trusted_roots {
        roots.extend(trusted.roots.iter().cloned());
    }
    if roots.is_empty() {
        return Err(
            "ssl_verify_client без ssl_client_certificate или ssl_trusted_certificate".into(),
        );
    }
    let mut builder = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider);
    // Если добавлен trusted_ca, стандартные hints включили бы и его subject.
    // Hints должны соответствовать только ssl_client_certificate (или быть
    // пустыми, когда задан только ssl_trusted_certificate).
    if request.trusted_ca.is_some() {
        builder = builder.clear_root_hint_subjects();
        if let Some(ca) = &ca_roots {
            builder = builder.add_root_hint_subjects(ca.subjects());
        }
    }
    if let Some(path) = &request.crl {
        let crls = load_crls(path)?;
        builder = builder
            .with_crls(crls)
            // fail-closed: неизвестный статус и просроченная CRL — ошибка.
            .enforce_revocation_expiration();
    }
    if verify == ClientVerify::Optional {
        builder = builder.allow_unauthenticated();
    }
    let verifier = builder
        .build()
        .map_err(|_| "клиентский verifier: ssl_client_certificate/ssl_crl не принят".to_string())?;
    Ok(Some(verifier))
}

pub(crate) fn certified_from_pem(cert_pem: &str, key_pem: &str) -> Result<CertifiedKey, String> {
    let certs = CertificateDer::pem_slice_iter(cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "сертификат не разобран".to_string())?;
    if certs.is_empty() {
        return Err("сертификат пуст".into());
    }
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|_| "ключ сертификата не разобран".to_string())?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| "ключ сертификата не принят".to_string())?;
    Ok(CertifiedKey::new(certs, signing))
}

fn certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey, String> {
    let certs = load_certs(cert_path, "ssl_certificate")?;
    let key = load_key(key_path, "ssl_certificate_key")?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| format!("ssl_certificate_key не принят: {}", key_path.display()))?;
    Ok(CertifiedKey::new(certs, signing))
}

fn client_roots(path: &Path) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path, "ssl_client_certificate")? {
        roots
            .add(cert)
            .map_err(|_| format!("ssl_client_certificate не принят: {}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("ssl_client_certificate пуст: {}", path.display()));
    }
    Ok(roots)
}

fn load_certs(path: &Path, name: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = read_limited(path, name)?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{name} не разобран: {}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{name} пуст: {}", path.display()));
    }
    Ok(certs)
}

fn load_key(path: &Path, name: &str) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_limited(path, name)?;
    PrivateKeyDer::from_pem_slice(&bytes)
        .map_err(|_| format!("{name} не разобран: {}", path.display()))
}

fn read_limited(path: &Path, name: &str) -> Result<Vec<u8>, String> {
    let meta =
        std::fs::metadata(path).map_err(|_| format!("{name}: нет файла {}", path.display()))?;
    if meta.len() > MAX_PEM_BYTES {
        return Err(format!("{name}: файл больше 1 МиБ"));
    }
    std::fs::read(path).map_err(|_| format!("{name}: нет файла {}", path.display()))
}

/// Запрос на сборку неизменяемого TLS-профиля обычного HTTP/1.1 upstream.
pub(crate) struct ClientTlsRequest {
    /// Эффективное TLS-имя: `proxy_ssl_name` или логический proxy host/имя
    /// upstream-группы. Используется и для проверки сертификата, и для SNI.
    pub name: String,
    /// `proxy_ssl_server_name` (nginx default off).
    pub server_name: bool,
    /// `proxy_ssl_verify` (безопасный default nginr — on).
    pub verify: bool,
    /// `proxy_ssl_trusted_certificate`: PEM-корни вместо webpki-roots.
    pub trusted: Option<PathBuf>,
    pub tls12: bool,
    pub tls13: bool,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    /// `proxy_ssl_session_reuse` (TLS resumption, не HTTP keepalive).
    pub session_reuse: bool,
}

/// Один раз собранный при загрузке конфига профиль TLS-клиента. `ClientConfig`
/// (вместе с его in-memory session store) делится только между подключениями
/// этого профиля; `id` входит в ключ HTTP keepalive-пула.
pub(crate) struct TlsClientProfile {
    pub config: Arc<ClientConfig>,
    pub name: ServerName<'static>,
    /// Строковая форма эффективного TLS-имени для ключа пула.
    pub name_label: String,
    pub verify: bool,
    pub mtls: bool,
    pub id: u64,
}

impl std::fmt::Debug for TlsClientProfile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TlsClientProfile")
            .field("id", &self.id)
            .field("verify", &self.verify)
            .field("mtls", &self.mtls)
            .finish()
    }
}

static NEXT_CLIENT_PROFILE_ID: AtomicU64 = AtomicU64::new(1);

/// Литеральное DNS-имя или IP, пригодное для `ServerName` (без порта, схемы,
/// пути и переменных).
pub(crate) fn valid_client_name(text: &str) -> bool {
    ServerName::try_from(text.to_string()).is_ok()
}

pub(crate) fn build_client_profile(request: ClientTlsRequest) -> Result<TlsClientProfile, String> {
    if request.client_cert.is_some() != request.client_key.is_some() {
        return Err(
            "proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе".into(),
        );
    }
    if !request.verify && request.trusted.is_some() {
        return Err("proxy_ssl_trusted_certificate несовместим с proxy_ssl_verify off".into());
    }
    let versions: &[&SupportedProtocolVersion] = match (request.tls12, request.tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("proxy_ssl_protocols пуст".into()),
    };
    let name = ServerName::try_from(request.name.clone())
        .map_err(|_| format!("proxy_ssl_name: {:?} не DNS-имя и не IP", request.name))?;
    let name_label = name.to_str().into_owned();
    let provider = ring_provider();
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|_| "proxy_ssl_protocols не поддерживаются".to_string())?;
    let builder = if request.verify {
        let roots = match &request.trusted {
            Some(path) => client_roots_named(path, "proxy_ssl_trusted_certificate")?,
            None => {
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                roots
            }
        };
        builder.with_root_certificates(roots)
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(Arc::clone(
                &provider,
            ))))
    };
    let mtls = request.client_cert.is_some();
    let mut config = match (&request.client_cert, &request.client_key) {
        (Some(cert), Some(key)) => {
            let certs = load_certs(cert, "proxy_ssl_certificate")?;
            let key = load_key(key, "proxy_ssl_certificate_key")?;
            builder.with_client_auth_cert(certs, key).map_err(|_| {
                "proxy_ssl_certificate/proxy_ssl_certificate_key: сертификат и ключ не совпадают или не приняты".to_string()
            })?
        }
        _ => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config.enable_sni = request.server_name;
    if !request.session_reuse {
        config.resumption = Resumption::disabled();
    }
    let id = NEXT_CLIENT_PROFILE_ID.fetch_add(1, Ordering::Relaxed);
    Ok(TlsClientProfile {
        config: Arc::new(config),
        name,
        name_label,
        verify: request.verify,
        mtls,
        id,
    })
}

fn client_roots_named(path: &Path, name: &str) -> Result<RootCertStore, String> {
    let mut roots = RootCertStore::empty();
    for cert in load_certs(path, name)? {
        roots
            .add(cert)
            .map_err(|_| format!("{name} не принят: {}", path.display()))?;
    }
    if roots.is_empty() {
        return Err(format!("{name} пуст: {}", path.display()));
    }
    Ok(roots)
}

fn load_crls(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let bytes = read_limited(path, "ssl_crl")?;
    if bytes.is_empty() {
        return Err(format!("ssl_crl пуст: {}", path.display()));
    }
    let pem = CertificateRevocationListDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("ssl_crl не разобран: {}", path.display()))?;
    if !pem.is_empty() {
        return Ok(pem);
    }
    // Не-PEM файл считается одним DER-encoded CRL. Проверку DER и подписи
    // выполняет WebPkiClientVerifier::build().
    Ok(vec![CertificateRevocationListDer::from(bytes.clone())])
}

#[derive(Debug)]
struct NoTickets;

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
enum CacheCapacity {
    Count(usize),
    Bytes(usize),
}

#[derive(Debug)]
struct SessionEntry {
    value: Vec<u8>,
    expires: Instant,
    order: u64,
}

#[derive(Debug, Default)]
struct TtlCache {
    entries: HashMap<Vec<u8>, SessionEntry>,
    order: BTreeMap<u64, Vec<u8>>,
    bytes: usize,
    next_order: u64,
}

/// Bounded in-memory stateful cache для rustls `StoresServerSessions` с TTL.
/// Бюджет `shared` считается по реальным размерам ключа и значения rustls, а
/// не по размеру объектов OpenSSL.
struct TtlSessionStore {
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

    fn with_clock(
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

fn hash_field(ctx: &mut ring::digest::Context, bytes: &[u8]) {
    ctx.update(&(bytes.len() as u64).to_le_bytes());
    ctx.update(bytes);
}

/// Отпечаток полной серверной TLS-политики для изоляции shared-хранилища
/// сессий. Включает версии, ciphers/curves, клиентский verifier (CA/CRL/
/// optional), сертификаты/ключи и ALPN.
fn policy_fingerprint(request: &TlsRequest) -> Result<String, String> {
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
            "{:?}|{:?}|{:?}|{:?}",
            request.verify_client, request.ciphers, request.curves, request.sessions
        )
        .as_bytes(),
    );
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

fn shared_session_store(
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

fn apply_sessions(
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

/// `proxy_ssl_verify off`: принимает любой сертификат (без проверки цепочки,
/// имени, срока и отзыва), но всё равно проверяет подпись рукопожатия ключом
/// предъявленного листового сертификата. Повторяет пример `NoCertificateVerification`
/// из rustls; не использовать для `verify on`.
struct NoCertificateVerification(Arc<CryptoProvider>);

impl std::fmt::Debug for NoCertificateVerification {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("NoCertificateVerification")
    }
}

impl ServerCertVerifier for NoCertificateVerification {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

struct NamedCerts {
    slots: Arc<CertSlots>,
}

impl std::fmt::Debug for NamedCerts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("сертификаты")
    }
}

impl ResolvesServerCert for NamedCerts {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let keys = self
            .slots
            .keys
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        if let Some(name) = client_hello.server_name() {
            if let Some(key) = keys.get(&name.to_ascii_lowercase()) {
                return Some(Arc::clone(key));
            }
        }
        self.slots
            .fallback
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use rustls::client::ClientConfig;
    use rustls::crypto::CryptoProvider;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::server::StoresServerSessions;
    use rustls::version::{TLS12, TLS13};
    use rustls::SupportedProtocolVersion;
    use rustls::{CipherSuite, NamedGroup, RootCertStore, SupportedCipherSuite};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use tokio::time::timeout;
    use tokio_rustls::TlsConnector;
    use tokio_util::sync::CancellationToken;

    use super::ring_provider;
    use crate::config::load;
    use crate::server::Server;

    fn slash(path: &Path) -> String {
        path.display().to_string().replace('\\', "/")
    }

    fn tls10_hello() -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x01]);
        body.extend(std::iter::repeat_n(0x11u8, 32));
        body.push(0);
        body.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        body.extend_from_slice(&[0x01, 0x00]);
        body.extend_from_slice(&[0x00, 0x00]);
        let mut hello = vec![0x01, 0x00, 0x00, body.len() as u8];
        hello.extend(body);
        let mut record = vec![0x16, 0x03, 0x01, 0x00, hello.len() as u8];
        record.extend(hello);
        record
    }

    struct Running {
        addrs: Vec<SocketAddr>,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        async fn boot(text: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("nginx.conf");
            std::fs::write(&path, text).unwrap();
            let config = load(&path).unwrap();
            let server = Server::bind(config).await.unwrap();
            let addrs = server.local_addrs();
            let shutdown = CancellationToken::new();
            let token = shutdown.clone();
            let task = tokio::spawn(async move {
                server.serve(token).await.unwrap();
            });
            Self {
                addrs,
                shutdown,
                task,
            }
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    fn client(
        roots: RootCertStore,
        versions: &[&'static SupportedProtocolVersion],
        alpn: &[&[u8]],
        identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
    ) -> Arc<ClientConfig> {
        let builder = ClientConfig::builder_with_provider(ring_provider())
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots);
        let mut config = match identity {
            Some((certs, key)) => builder.with_client_auth_cert(certs, key).unwrap(),
            None => builder.with_no_client_auth(),
        };
        config.alpn_protocols = alpn.iter().map(|item| item.to_vec()).collect();
        Arc::new(config)
    }

    fn trust(cert: &CertificateDer<'static>) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        roots.add(cert.clone()).unwrap();
        roots
    }

    fn ring_suite(suite: CipherSuite) -> SupportedCipherSuite {
        rustls::crypto::ring::ALL_CIPHER_SUITES
            .iter()
            .copied()
            .find(|candidate| candidate.suite() == suite)
            .unwrap()
    }

    fn provider_with(
        suites: Option<Vec<SupportedCipherSuite>>,
        groups: Option<Vec<&'static dyn rustls::crypto::SupportedKxGroup>>,
    ) -> Arc<CryptoProvider> {
        let mut provider = (*ring_provider()).clone();
        if let Some(suites) = suites {
            provider.cipher_suites = suites;
        }
        if let Some(groups) = groups {
            provider.kx_groups = groups;
        }
        Arc::new(provider)
    }

    fn client_with_provider(
        roots: RootCertStore,
        versions: &[&'static SupportedProtocolVersion],
        alpn: &[&[u8]],
        provider: Arc<CryptoProvider>,
    ) -> Arc<ClientConfig> {
        let mut config = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        config.alpn_protocols = alpn.iter().map(|item| item.to_vec()).collect();
        Arc::new(config)
    }

    async fn connect_info(
        config: Arc<ClientConfig>,
        addr: SocketAddr,
    ) -> std::io::Result<(CipherSuite, Option<NamedGroup>, bool)> {
        let tcp = TcpStream::connect(addr).await?;
        let connector = TlsConnector::from(config);
        let name = ServerName::try_from("localhost").unwrap();
        let stream = timeout(Duration::from_secs(3), connector.connect(name, tcp))
            .await
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::TimedOut, err))??;
        let connection = stream.get_ref().1;
        let suite = connection
            .negotiated_cipher_suite()
            .map(|suite| suite.suite())
            .ok_or_else(|| std::io::Error::other("нет выбранного cipher suite"))?;
        let group = connection
            .negotiated_key_exchange_group()
            .map(|group| group.name());
        let resumed = matches!(
            connection.handshake_kind(),
            Some(rustls::HandshakeKind::Resumed)
        );
        Ok((suite, group, resumed))
    }

    fn write_ca(
        dir: &Path,
        stem: &str,
    ) -> (rcgen::CertificateParams, rcgen::KeyPair, std::path::PathBuf) {
        let mut params = rcgen::CertificateParams::new(vec![format!("{stem}.example")]).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let path = dir.join(format!("{stem}.pem"));
        std::fs::write(&path, cert.pem()).unwrap();
        (params, key, path)
    }

    async fn tls_get(config: Arc<ClientConfig>, addr: SocketAddr) -> std::io::Result<String> {
        let tcp = TcpStream::connect(addr).await?;
        let connector = TlsConnector::from(config);
        let name = ServerName::try_from("localhost").unwrap();
        let mut stream = timeout(Duration::from_secs(3), connector.connect(name, tcp))
            .await
            .map_err(|err| std::io::Error::new(std::io::ErrorKind::TimedOut, err))??;
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await?;
        let mut buf = Vec::new();
        match timeout(Duration::from_secs(3), stream.read_to_end(&mut buf)).await {
            Ok(Ok(_)) if buf.is_empty() => Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "пусто",
            )),
            Ok(Ok(_)) => Ok(String::from_utf8_lossy(&buf).into_owned()),
            Ok(Err(err)) => Err(err),
            Err(_) => Err(std::io::Error::new(std::io::ErrorKind::TimedOut, "таймаут")),
        }
    }

    fn localhost_material() -> (String, String, CertificateDer<'static>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = CertificateDer::from(cert.der().to_vec());
        (cert.pem(), key.serialize_pem(), der)
    }

    #[tokio::test]
    async fn https_serves_the_file_and_rejects_old_tls() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::write(public.join("index.html"), "SECURE").unwrap();
        let (cert_pem, key_pem, der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let text = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_protocols TLSv1.2; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&public)
        );
        let running = Running::boot(&text).await;
        let addr = running.addrs[0];
        let roots = trust(&der);
        let ok = tls_get(client(roots.clone(), &[&TLS12], &[b"http/1.1"], None), addr)
            .await
            .unwrap();
        assert!(ok.contains("200"), "{ok}");
        assert!(ok.contains("SECURE"), "{ok}");
        let only13 = tls_get(client(roots, &[&TLS13], &[b"http/1.1"], None), addr).await;
        assert!(only13.is_err(), "{only13:?}");
        let h2 = tls_get(client(trust(&der), &[&TLS12], &[b"h2"], None), addr).await;
        assert!(h2.is_err(), "{h2:?}");
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        tcp.write_all(&tls10_hello()).await.unwrap();
        let mut buf = [0u8; 128];
        let read = timeout(Duration::from_secs(2), tcp.read(&mut buf)).await;
        match read {
            Ok(Ok(0)) => {}
            Ok(Ok(n)) => {
                assert_eq!(buf[0], 0x15, "{buf:?}");
                assert!(!buf[..n].windows(4).any(|part| part == b"HTTP"));
            }
            Ok(Err(_)) => {}
            Err(_) => panic!("tls 1.0 не оборван"),
        }
        running.stop().await;
    }

    #[tokio::test]
    async fn http_redirects_to_https() {
        let running = Running::boot(
            "http { server { listen 127.0.0.1:0; return 301 https://$host$request_uri; } }\n",
        )
        .await;
        let mut tcp = TcpStream::connect(running.addrs[0]).await.unwrap();
        tcp.write_all(b"GET /a?x=1 HTTP/1.1\r\nHost: Example.Test:9\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut buf = Vec::new();
        let _ = timeout(Duration::from_secs(2), tcp.read_to_end(&mut buf)).await;
        let text = String::from_utf8_lossy(&buf);
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains("301"), "{text}");
        assert!(
            lower.contains("location: https://example.test/a?x=1"),
            "{text}"
        );
        running.stop().await;
    }

    struct Issued {
        der: CertificateDer<'static>,
        key: PrivateKeyDer<'static>,
    }

    fn issue_client(ca_params: &rcgen::CertificateParams, ca_key: &rcgen::KeyPair) -> Issued {
        issue_client_serial(ca_params, ca_key, None)
    }

    fn issue_client_serial(
        ca_params: &rcgen::CertificateParams,
        ca_key: &rcgen::KeyPair,
        serial: Option<u64>,
    ) -> Issued {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.example".to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        params.serial_number = serial.map(rcgen::SerialNumber::from);
        let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        Issued {
            der: CertificateDer::from(cert.der().to_vec()),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
    }

    fn make_crl(
        ca_params: &rcgen::CertificateParams,
        ca_key: &rcgen::KeyPair,
        revoked: Option<u64>,
        this_year: i32,
        next_year: i32,
    ) -> rcgen::CertificateRevocationList {
        let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
        let revoked_certs = revoked
            .map(|serial| rcgen::RevokedCertParams {
                serial_number: rcgen::SerialNumber::from(serial),
                revocation_time: rcgen::date_time_ymd(this_year, 1, 1),
                reason_code: Some(rcgen::RevocationReason::KeyCompromise),
                invalidity_date: None,
            })
            .into_iter()
            .collect();
        rcgen::CertificateRevocationListParams {
            this_update: rcgen::date_time_ymd(this_year, 1, 1),
            next_update: rcgen::date_time_ymd(next_year, 1, 1),
            crl_number: rcgen::SerialNumber::from(1u64),
            issuing_distribution_point: None,
            revoked_certs,
            key_identifier_method: rcgen::KeyIdMethod::Sha256,
        }
        .signed_by(&issuer)
        .unwrap()
    }

    #[tokio::test]
    async fn untrusted_client_certificate_does_not_open() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::write(public.join("index.html"), "SECURE").unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let server_cert = dir.path().join("cert.pem");
        let server_key = dir.path().join("key.pem");
        std::fs::write(&server_cert, cert_pem).unwrap();
        std::fs::write(&server_key, key_pem).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let trusted = issue_client(&ca_params, &ca_key);
        let stranger_key = rcgen::KeyPair::generate().unwrap();
        let mut stranger_params =
            rcgen::CertificateParams::new(vec!["stranger.example".to_string()]).unwrap();
        stranger_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let stranger_cert = stranger_params.self_signed(&stranger_key).unwrap();
        let stranger = Issued {
            der: CertificateDer::from(stranger_cert.der().to_vec()),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(stranger_key.serialize_der())),
        };
        let text = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_client_certificate \"{}\"; ssl_verify_client on; root \"{}\"; }} }}\n",
            slash(&server_cert),
            slash(&server_key),
            slash(&ca_path),
            slash(&public)
        );
        let running = Running::boot(&text).await;
        let addr = running.addrs[0];
        let roots = trust(&server_der);
        let good = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![trusted.der], trusted.key)),
            ),
            addr,
        )
        .await
        .unwrap();
        assert!(good.contains("SECURE"), "{good}");
        let bad = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![stranger.der], stranger.key)),
            ),
            addr,
        )
        .await;
        assert!(bad.is_err(), "{bad:?}");
        let missing = tls_get(client(roots, &[&TLS12, &TLS13], &[b"http/1.1"], None), addr).await;
        assert!(missing.is_err(), "{missing:?}");
        running.stop().await;
    }

    #[test]
    fn quic_builds_with_the_configured_client_verifier() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem, _) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let mut ca_params = rcgen::CertificateParams::new(vec!["ca.example".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let ca_path = dir.path().join("ca.pem");
        std::fs::write(&ca_path, ca_cert.pem()).unwrap();
        let identity = || crate::tls::Identity {
            names: vec!["localhost".to_string()],
            default: true,
            cert: cert.clone(),
            key: key.clone(),
        };
        let mut request = crate::tls::TlsRequest::new(true, true, Some(ca_path), true);
        request.identities = vec![identity()];
        let verified = crate::tls::build(request).unwrap();
        assert!(verified.client_auth);
        assert!(verified.client_verifier.is_some());
        let quic = super::quic_rustls(&verified).unwrap();
        assert_eq!(quic.alpn_protocols, vec![b"h3".to_vec()]);
        assert_eq!(quic.max_early_data_size, 0);

        let mut request = crate::tls::TlsRequest::new(true, true, None, false);
        request.identities = vec![identity()];
        let plain = crate::tls::build(request).unwrap();
        assert!(!plain.client_auth);
        assert!(plain.client_verifier.is_none());
        assert!(super::quic_rustls(&plain).is_ok());
    }

    #[test]
    fn rejects_old_protocols_and_unknown_return_variable() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        let cases = [
            (
                "http { server { listen 127.0.0.1:9 ssl; ssl_protocols TLSv1; ssl_certificate a; ssl_certificate_key b; } }\n",
                "ниже 1.2",
            ),
            (
                "http { server { listen 127.0.0.1:9; return 301 https://$hostname; } }\n",
                "ещё не принимается",
            ),
            (
                "http { server { listen 127.0.0.1:9 ssl; } }\n",
                "без сертификата",
            ),
        ];
        for (text, needle) in cases {
            std::fs::write(&path, text).unwrap();
            let err = load(&path).unwrap_err();
            assert!(err.to_string().contains(needle), "{text} -> {err}");
        }
    }

    #[tokio::test]
    async fn http2_and_http1_share_the_tls_listener() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::write(public.join("index.html"), "H2TLS").unwrap();
        let (cert_pem, key_pem, der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let text = format!(
            "http {{ http2 on; server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&public)
        );
        let running = Running::boot(&text).await;
        let addr = running.addrs[0];
        let roots = trust(&der);
        let tcp = TcpStream::connect(addr).await.unwrap();
        let connector =
            TlsConnector::from(client(roots.clone(), &[&TLS12, &TLS13], &[b"h2"], None));
        let name = ServerName::try_from("localhost").unwrap();
        let tls = timeout(Duration::from_secs(3), connector.connect(name, tcp))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(b"h2".as_ref()));
        let (mut h2client, conn) = h2::client::handshake(tls).await.unwrap();
        tokio::spawn(conn);
        let request = hyper::Request::builder().uri("/").body(()).unwrap();
        let (response, _send) = h2client.send_request(request, true).unwrap();
        let response = timeout(Duration::from_secs(3), response)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(response.status(), hyper::StatusCode::OK);
        let mut body = response.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let len = chunk.len();
            data.extend_from_slice(&chunk);
            let _ = body.flow_control().release_capacity(len);
        }
        assert_eq!(data, b"H2TLS");
        let http1 = tls_get(client(roots, &[&TLS12, &TLS13], &[b"http/1.1"], None), addr)
            .await
            .unwrap();
        assert!(http1.contains("H2TLS"), "{http1}");
        running.stop().await;
    }

    #[tokio::test]
    async fn ssl_verify_client_optional_checks_presented_certificate_and_off_allows_none() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::write(public.join("index.html"), "OPTIONAL").unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "optional_ca");
        let trusted = issue_client_serial(&ca_params, &ca_key, Some(2001));
        let stranger_key = rcgen::KeyPair::generate().unwrap();
        let mut stranger_params =
            rcgen::CertificateParams::new(vec!["stranger.example".to_string()]).unwrap();
        stranger_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let stranger_cert = stranger_params.self_signed(&stranger_key).unwrap();
        let stranger = Issued {
            der: CertificateDer::from(stranger_cert.der().to_vec()),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(stranger_key.serialize_der())),
        };
        let text = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_client_certificate \"{}\"; ssl_verify_client optional; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&ca_path),
            slash(&public)
        );
        let running = Running::boot(&text).await;
        let addr = running.addrs[0];
        let roots = trust(&server_der);
        let anonymous = tls_get(
            client(roots.clone(), &[&TLS12, &TLS13], &[b"http/1.1"], None),
            addr,
        )
        .await
        .unwrap();
        assert!(anonymous.contains("OPTIONAL"), "{anonymous}");
        let valid = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![trusted.der], trusted.key)),
            ),
            addr,
        )
        .await
        .unwrap();
        assert!(valid.contains("OPTIONAL"), "{valid}");
        let invalid = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![stranger.der], stranger.key)),
            ),
            addr,
        )
        .await;
        assert!(
            invalid.is_err(),
            "optional принял предъявленный чужой сертификат: {invalid:?}"
        );
        running.stop().await;

        let off_text = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_verify_client off; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&public)
        );
        let running = Running::boot(&off_text).await;
        let off = tls_get(
            client(trust(&server_der), &[&TLS12, &TLS13], &[b"http/1.1"], None),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert!(off.contains("OPTIONAL"), "{off}");
        running.stop().await;
    }

    #[tokio::test]
    async fn ssl_trusted_certificate_extends_roots_without_ca_hints() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::write(public.join("index.html"), "TRUSTED").unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let (ca1_params, ca1_key, ca1_path) = write_ca(dir.path(), "ca1");
        let (ca2_params, ca2_key, ca2_path) = write_ca(dir.path(), "ca2");
        let ca1_client = issue_client_serial(&ca1_params, &ca1_key, Some(3001));
        let ca2_client = issue_client_serial(&ca2_params, &ca2_key, Some(3002));
        let both = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_client_certificate \"{}\"; ssl_trusted_certificate \"{}\"; ssl_verify_client on; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&ca1_path),
            slash(&ca2_path),
            slash(&public)
        );
        let conf = dir.path().join("nginx.conf");
        std::fs::write(&conf, &both).unwrap();
        let config = load(&conf).unwrap();
        let setup = config.tls.as_ref().unwrap();
        assert_eq!(
            setup
                .client_verifier
                .as_ref()
                .unwrap()
                .root_hint_subjects()
                .len(),
            1,
            "CA hints должны содержать только ssl_client_certificate"
        );
        let running = Running::boot(&both).await;
        let addr = running.addrs[0];
        let roots = trust(&server_der);
        // CA1 — обычный client_ca, CA2 — только из trusted_certificate.
        for issued in [ca1_client, ca2_client] {
            let ok = tls_get(
                client(
                    roots.clone(),
                    &[&TLS12, &TLS13],
                    &[b"http/1.1"],
                    Some((vec![issued.der], issued.key)),
                ),
                addr,
            )
            .await
            .unwrap();
            assert!(ok.contains("TRUSTED"), "{ok}");
        }
        running.stop().await;

        let trusted_only = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_trusted_certificate \"{}\"; ssl_verify_client on; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&ca2_path),
            slash(&public)
        );
        std::fs::write(&conf, &trusted_only).unwrap();
        let config = load(&conf).unwrap();
        let setup = config.tls.as_ref().unwrap();
        assert!(
            setup
                .client_verifier
                .as_ref()
                .unwrap()
                .root_hint_subjects()
                .is_empty(),
            "trusted-only не должен отправлять CA hints"
        );
        let running = Running::boot(&trusted_only).await;
        let ca2_again = issue_client_serial(&ca2_params, &ca2_key, Some(3003));
        let ok = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![ca2_again.der], ca2_again.key)),
            ),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert!(ok.contains("TRUSTED"), "{ok}");
        let ca1_again = issue_client_serial(&ca1_params, &ca1_key, Some(3004));
        let rejected = tls_get(
            client(
                roots,
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![ca1_again.der], ca1_again.key)),
            ),
            running.addrs[0],
        )
        .await;
        assert!(rejected.is_err(), "trusted-only пустил CA1: {rejected:?}");
        running.stop().await;
    }

    #[tokio::test]
    async fn ssl_crl_rejects_revoked_and_expired_in_pem_and_der() {
        let dir = tempfile::tempdir().unwrap();
        let public = dir.path().join("public");
        std::fs::create_dir(&public).unwrap();
        std::fs::write(public.join("index.html"), "CRL").unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "crl_ca");
        let revoked = issue_client_serial(&ca_params, &ca_key, Some(4001));
        let valid = issue_client_serial(&ca_params, &ca_key, Some(4002));
        let crl = make_crl(&ca_params, &ca_key, Some(4001), 2026, 2035);
        let crl_pem = dir.path().join("crl.pem");
        std::fs::write(&crl_pem, crl.pem().unwrap()).unwrap();
        let text = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_client_certificate \"{}\"; ssl_verify_client on; ssl_crl \"{}\"; root \"{}\"; }} }}\n",
            slash(&cert),
            slash(&key),
            slash(&ca_path),
            slash(&crl_pem),
            slash(&public)
        );
        let running = Running::boot(&text).await;
        let roots = trust(&server_der);
        let ok = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![valid.der.clone()], valid.key.clone_key())),
            ),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert!(ok.contains("CRL"), "{ok}");
        let bad = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![revoked.der], revoked.key)),
            ),
            running.addrs[0],
        )
        .await;
        assert!(bad.is_err(), "отозванный клиент допущен: {bad:?}");
        running.stop().await;

        // DER-файл без PEM-обёртки загружается тем же ssl_crl.
        let crl_der = dir.path().join("crl.der");
        std::fs::write(&crl_der, crl.der().as_ref()).unwrap();
        let der_text = text.replace(&slash(&crl_pem), &slash(&crl_der));
        let running = Running::boot(&der_text).await;
        let ok = tls_get(
            client(
                roots.clone(),
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![valid.der.clone()], valid.key.clone_key())),
            ),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert!(ok.contains("CRL"), "{ok}");
        running.stop().await;

        // Просроченная CRL отвергается политикой even для неотозванного cert.
        let expired = make_crl(&ca_params, &ca_key, None, 2019, 2020);
        let expired_path = dir.path().join("expired.pem");
        std::fs::write(&expired_path, expired.pem().unwrap()).unwrap();
        let expired_text = text.replace(&slash(&crl_pem), &slash(&expired_path));
        let running = Running::boot(&expired_text).await;
        let rejected = tls_get(
            client(
                roots,
                &[&TLS12, &TLS13],
                &[b"http/1.1"],
                Some((vec![valid.der], valid.key)),
            ),
            running.addrs[0],
        )
        .await;
        assert!(rejected.is_err(), "просроченная CRL принята: {rejected:?}");
        running.stop().await;
    }

    #[tokio::test]
    async fn ssl_ciphers_allowlist_order_and_tls13_are_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let base = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; root \"/\"; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ",
            slash(&cert),
            slash(&key)
        );
        let roots = trust(&server_der);
        let aes128 = ring_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        let aes256 = ring_suite(CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);

        let one = format!(
            "{base} ssl_protocols TLSv1.2; ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384; }} }}"
        );
        let running = Running::boot(&one).await;
        let rejected = connect_info(
            client_with_provider(
                roots.clone(),
                &[&TLS12],
                &[b"http/1.1"],
                provider_with(Some(vec![aes128]), None),
            ),
            running.addrs[0],
        )
        .await;
        assert!(rejected.is_err(), "невыбранный AES128 прошёл: {rejected:?}");
        let (suite, _, _) = connect_info(
            client_with_provider(
                roots.clone(),
                &[&TLS12],
                &[b"http/1.1"],
                provider_with(Some(vec![aes256]), None),
            ),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert_eq!(suite, CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384);
        running.stop().await;

        let ordered = format!(
            "{base} ssl_protocols TLSv1.2; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384; ssl_prefer_server_ciphers {{prefer}}; }} }}"
        );
        let client_order = || {
            client_with_provider(
                roots.clone(),
                &[&TLS12],
                &[b"http/1.1"],
                provider_with(Some(vec![aes256, aes128]), None),
            )
        };
        let running = Running::boot(&ordered.replace("{prefer}", "off")).await;
        let (suite, _, _) = connect_info(client_order(), running.addrs[0])
            .await
            .unwrap();
        assert_eq!(
            suite,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            "prefer off должен следовать порядку клиента"
        );
        running.stop().await;
        let running = Running::boot(&ordered.replace("{prefer}", "on")).await;
        let (suite, _, _) = connect_info(client_order(), running.addrs[0])
            .await
            .unwrap();
        assert_eq!(
            suite,
            CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            "prefer on должен следовать порядку сервера"
        );
        running.stop().await;

        // ssl_ciphers ограничивает только TLS1.2: TLS1.3-наборы остаются
        // фиксированными тремя ring-наборами.
        let tls13_config = format!(
            "{base} ssl_protocols TLSv1.3; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; }} }}"
        );
        let running = Running::boot(&tls13_config).await;
        let chacha = rustls::crypto::ring::cipher_suite::TLS13_CHACHA20_POLY1305_SHA256;
        let (suite, _, _) = connect_info(
            client_with_provider(
                roots,
                &[&TLS13],
                &[b"http/1.1"],
                provider_with(Some(vec![chacha]), None),
            ),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert_eq!(suite, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
        running.stop().await;
    }

    #[tokio::test]
    async fn ssl_ecdh_curve_restricts_tls12_handshake_groups() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let text = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; root \"/\"; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_protocols TLSv1.2; ssl_ecdh_curve secp384r1; }} }}\n",
            slash(&cert),
            slash(&key)
        );
        let running = Running::boot(&text).await;
        let roots = trust(&server_der);
        let rejected = connect_info(
            client_with_provider(
                roots.clone(),
                &[&TLS12],
                &[b"http/1.1"],
                provider_with(None, Some(vec![rustls::crypto::ring::kx_group::X25519])),
            ),
            running.addrs[0],
        )
        .await;
        assert!(rejected.is_err(), "запрещённая X25519 прошла: {rejected:?}");
        let (_, group, _) = connect_info(
            client_with_provider(
                roots,
                &[&TLS12],
                &[b"http/1.1"],
                provider_with(None, Some(vec![rustls::crypto::ring::kx_group::SECP384R1])),
            ),
            running.addrs[0],
        )
        .await
        .unwrap();
        assert_eq!(group, Some(NamedGroup::secp384r1));
        running.stop().await;
    }

    #[tokio::test]
    async fn ssl_session_cache_timeout_and_tickets_change_resumption() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem, server_der) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let base = format!(
            "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; root \"/\"; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_protocols TLSv1.2; ",
            slash(&cert),
            slash(&key)
        );
        let roots = trust(&server_der);
        let persistent = client(roots.clone(), &[&TLS12], &[b"http/1.1"], None);
        let running = Running::boot(&format!(
            "{base} ssl_session_cache builtin:4; ssl_session_tickets off; }} }}"
        ))
        .await;
        let (_, _, first) = connect_info(persistent.clone(), running.addrs[0])
            .await
            .unwrap();
        assert!(!first);
        let (_, _, second) = connect_info(persistent, running.addrs[0]).await.unwrap();
        assert!(second, "stateful TLS1.2 session cache не возобновил сессию");
        running.stop().await;

        let fresh = client(roots.clone(), &[&TLS12], &[b"http/1.1"], None);
        let running = Running::boot(&format!(
            "{base} ssl_session_cache off; ssl_session_tickets off; }} }}"
        ))
        .await;
        let (_, _, first) = connect_info(fresh.clone(), running.addrs[0]).await.unwrap();
        assert!(!first);
        let (_, _, second) = connect_info(fresh, running.addrs[0]).await.unwrap();
        assert!(!second, "ssl_session_cache off возобновил сессию");
        running.stop().await;

        let ticket_client = client(roots.clone(), &[&TLS12], &[b"http/1.1"], None);
        let running = Running::boot(&format!(
            "{base} ssl_session_cache none; ssl_session_tickets on; }} }}"
        ))
        .await;
        let (_, _, first) = connect_info(ticket_client.clone(), running.addrs[0])
            .await
            .unwrap();
        assert!(!first);
        let (_, _, second) = connect_info(ticket_client, running.addrs[0]).await.unwrap();
        assert!(second, "stateless TLS1.2 ticket не возобновил сессию");
        running.stop().await;

        // off обязан запретить и TLS1.3 tickets (send_tls13_tickets = 0).
        let base13 = base.replace("ssl_protocols TLSv1.2;", "ssl_protocols TLSv1.3;");
        let tls13_client = client(roots, &[&TLS13], &[b"http/1.1"], None);
        let running = Running::boot(&format!(
            "{base13} ssl_session_cache builtin:4; ssl_session_tickets off; }} }}"
        ))
        .await;
        let (_, _, first) = connect_info(tls13_client.clone(), running.addrs[0])
            .await
            .unwrap();
        assert!(!first);
        let (_, _, second) = connect_info(tls13_client, running.addrs[0]).await.unwrap();
        assert!(!second, "ssl_session_tickets off выдал TLS1.3 ticket");
        running.stop().await;
    }

    #[test]
    fn ttl_session_store_bounds_count_bytes_and_expiry() {
        let base = Instant::now();
        let ticks = Arc::new(AtomicU64::new(0));
        let current = {
            let ticks = Arc::clone(&ticks);
            Arc::new(move || base + Duration::from_secs(ticks.load(Ordering::SeqCst)))
        };
        let store = super::TtlSessionStore::with_clock(
            super::CacheCapacity::Count(2),
            Duration::from_secs(5),
            current,
        );
        assert!(store.put(vec![1], vec![10]));
        assert!(store.put(vec![2], vec![20]));
        assert!(store.put(vec![3], vec![30]));
        assert!(
            store.get(&[1]).is_none(),
            "count capacity не вытеснил старый ключ"
        );
        assert!(store.get(&[2]).is_some());
        ticks.store(6, Ordering::SeqCst);
        assert!(store.take(&[3]).is_none(), "TTL не истёк");
        assert!(store.put(vec![4], vec![40]));

        let ticks = Arc::new(AtomicU64::new(0));
        let current = {
            let ticks = Arc::clone(&ticks);
            Arc::new(move || base + Duration::from_secs(ticks.load(Ordering::SeqCst)))
        };
        let store = super::TtlSessionStore::with_clock(
            super::CacheCapacity::Bytes(10),
            Duration::from_secs(5),
            current,
        );
        // key+value = 5 байт, затем 6 байт: суммарно 11 > 10 — старый вытеснен.
        assert!(store.put(vec![1, 1], vec![1, 2, 3]));
        assert!(store.put(vec![2, 2], vec![1, 2, 3, 4]));
        assert!(store.get(&[1, 1]).is_none(), "bytes budget не вытеснил");
        assert!(store.get(&[2, 2]).is_some());
        assert!(!store.put(vec![3, 3], vec![0; 9]), "запись больше бюджета");
    }

    #[test]
    fn shared_session_zone_is_isolated_by_tls_policy_fingerprint() {
        let dir = tempfile::tempdir().unwrap();
        let (cert_pem, key_pem, _) = localhost_material();
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, cert_pem).unwrap();
        std::fs::write(&key, key_pem).unwrap();
        let (_ca_params, _ca_key, ca_path) = write_ca(dir.path(), "shared_ca");
        let zone = format!("nginr_test_shared_{}", std::process::id());
        let mut request = crate::tls::TlsRequest::new(true, true, None, false);
        request.identities = vec![crate::tls::Identity {
            names: vec!["localhost".to_string()],
            default: true,
            cert: cert.clone(),
            key: key.clone(),
        }];
        request.sessions.cache = Some(crate::tls::SessionCacheConfig::Shared {
            name: zone.clone(),
            bytes: 65536,
        });
        request.sessions.timeout = Some(Duration::from_secs(30));
        let first = crate::tls::build(request).unwrap();
        let mut same = crate::tls::TlsRequest::new(true, true, None, false);
        same.identities = vec![crate::tls::Identity {
            names: vec!["localhost".to_string()],
            default: true,
            cert: cert.clone(),
            key: key.clone(),
        }];
        same.sessions.cache = Some(crate::tls::SessionCacheConfig::Shared {
            name: zone.clone(),
            bytes: 65536,
        });
        same.sessions.timeout = Some(Duration::from_secs(30));
        let second = crate::tls::build(same).unwrap();
        assert!(
            Arc::ptr_eq(&first.session_storage, &second.session_storage),
            "одинаковая политика должна делить shared store"
        );

        let mut other_policy = crate::tls::TlsRequest::new(true, true, Some(ca_path), false);
        other_policy.trusted_ca = None;
        other_policy.verify_client = crate::tls::ClientVerify::On;
        other_policy.identities = vec![crate::tls::Identity {
            names: vec!["localhost".to_string()],
            default: true,
            cert,
            key,
        }];
        other_policy.sessions.cache = Some(crate::tls::SessionCacheConfig::Shared {
            name: zone,
            bytes: 65536,
        });
        other_policy.sessions.timeout = Some(Duration::from_secs(30));
        let other = crate::tls::build(other_policy).unwrap();
        assert!(
            !Arc::ptr_eq(&first.session_storage, &other.session_storage),
            "разные mTLS-политики не должны делить shared store"
        );
        assert!(
            other
                .warnings
                .iter()
                .any(|warning| warning.contains("другой TLS-политикой")),
            "{:?}",
            other.warnings
        );
        assert!(
            other
                .warnings
                .iter()
                .any(|warning| warning.contains("бюджет фактических байтов")),
            "{:?}",
            other.warnings
        );
    }
}
