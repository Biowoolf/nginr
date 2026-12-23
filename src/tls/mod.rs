mod client;
mod ocsp;
mod quic;
mod server;
mod session;
#[cfg(test)]
mod tests;

pub(crate) use client::{
    build_client_config, build_client_profile, valid_client_name, ClientTlsRequest, TlsClientOwner,
    TlsClientProfile,
};
pub(crate) use quic::quic_rustls;
pub(crate) use server::{certified_from_pem, CertSlots};

use server::*;
use session::*;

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

/// `ssl_ocsp off|on|leaf` для клиентского сертификата после проверки цепочки.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub(crate) enum ClientOcsp {
    #[default]
    Off,
    On,
    Leaf,
}

/// `ssl_ocsp_cache off|shared:name:size` для клиентского OCSP.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub(crate) enum OcspCache {
    #[default]
    Off,
    Shared {
        name: String,
        bytes: usize,
    },
}

/// Политика `ssl_ocsp` для проверки представленной клиентской цепочки после
/// рукопожатия, уже вне синхронного callback rustls.
#[derive(Clone, Debug)]
pub(crate) struct ClientOcspPolicy {
    pub(crate) mode: ClientOcsp,
    pub(crate) trust: Vec<Vec<u8>>,
    pub(crate) responder: Option<String>,
    pub(crate) cache: OcspCache,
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
    /// Клиентский OCSP проверяется после рукопожатия, асинхронно.
    pub(crate) client_ocsp: Option<ClientOcspPolicy>,
    /// Ring provider после применения `ssl_ciphers` и `ssl_ecdh_curve`.
    /// Его же получает QUIC, поэтому ограничения одинаковы для TCP и HTTP/3.
    pub(crate) provider: Arc<CryptoProvider>,
    pub(crate) session_storage: Arc<dyn StoresServerSessions>,
    pub(crate) ticketer: Arc<dyn ProducesTickets>,
    pub(crate) send_tls13_tickets: usize,
    /// Политика `ssl_session_*` этой двери. Reload сверяет её вместе с сертификатом.
    pub(crate) sessions: SessionSettings,
    pub(crate) ignore_client_order: bool,
    /// WARN, порождённые эффективной TLS-политикой (DHE, shared-кэш, ...).
    pub(crate) warnings: Vec<String>,
    /// TCP listener объявляет `acme-tls/1` для ACME TLS-ALPN-01.
    pub(crate) acme_tls_alpn: bool,
    /// HTTP ALPN без `acme-tls/1`, чтобы обычный клиент не получил challenge-протокол.
    pub(crate) http_alpn: Vec<Vec<u8>>,
    /// Сетевые staple файловых сертификатов: обновление после `nextUpdate` или 300 с.
    pub(crate) staples: Vec<NetworkStaple>,
}

/// Цель фонового обновления сетевого staple. Файл `ssl_stapling_file` сюда не попадает.
#[derive(Clone, Debug)]
pub(crate) struct NetworkStaple {
    pub cert: PathBuf,
    pub names: Vec<String>,
    pub default: bool,
    pub verify: bool,
    pub responder: Option<String>,
}

const STAPLE_RETRY: Duration = Duration::from_secs(300);

/// Оставляет session cache и ticketer, если сертификат и `ssl_session_*` те же.
pub(crate) fn reuse_sessions(new: &mut TlsSetup, old: &TlsSetup) {
    if new.sessions != old.sessions {
        return;
    }
    let next = new.slots.identity_ders();
    let previous = old.slots.identity_ders();
    if next.is_empty() || next != previous {
        return;
    }
    let mut config = (*new.config).clone();
    config.session_storage = Arc::clone(&old.session_storage);
    config.ticketer = Arc::clone(&old.ticketer);
    config.send_tls13_tickets = old.send_tls13_tickets;
    new.config = Arc::new(config);
    new.session_storage = Arc::clone(&old.session_storage);
    new.ticketer = Arc::clone(&old.ticketer);
    new.send_tls13_tickets = old.send_tls13_tickets;
}

impl TlsSetup {
    /// Один проход обновления сетевых staple этого профиля.
    pub(crate) fn refresh_staples_now(&self) {
        for target in &self.staples {
            refresh_file_staple(&self.slots, target);
        }
    }

    pub(crate) fn staple_refresh_wait(&self) -> Duration {
        self.staples
            .iter()
            .map(|target| {
                let current = self.slots.current_ocsp(&target.names);
                staple_refresh_wait(&target.cert, current.as_deref())
            })
            .min()
            .unwrap_or(STAPLE_RETRY)
    }

    pub(crate) async fn verify_client_ocsp(&self, chain: &[Vec<u8>]) -> bool {
        let Some(policy) = &self.client_ocsp else {
            return true;
        };
        let Some(end_entity) = chain.first() else {
            return true;
        };
        let now_unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or(0);
        client_ocsp_ok(
            policy.mode,
            end_entity,
            &chain[1..],
            &policy.trust,
            now_unix,
            policy.responder.as_deref(),
            &policy.cache,
        )
        .await
    }
}

/// Пауза до следующего обновления: `nextUpdate`, иначе 300 секунд.
pub(crate) fn staple_refresh_wait(cert: &Path, staple: Option<&[u8]>) -> Duration {
    let Some(bytes) = staple else {
        return STAPLE_RETRY;
    };
    match ocsp::staple_next_unix(cert, bytes) {
        Some(next) => {
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|elapsed| elapsed.as_secs())
                .unwrap_or(0);
            Duration::from_secs(next.saturating_sub(now))
        }
        None => STAPLE_RETRY,
    }
}

pub(crate) fn refresh_file_staple(slots: &CertSlots, target: &NetworkStaple) {
    refresh_live_staple(
        slots,
        &target.names,
        target.default,
        &target.cert,
        target.verify,
        target.responder.as_deref(),
    );
}

/// Обновить сетевой staple в живых слотах. Рукопожатие этот вызов не ждёт.
pub(crate) fn refresh_live_staple(
    slots: &CertSlots,
    names: &[String],
    default: bool,
    cert_path: &Path,
    verify: bool,
    responder: Option<&str>,
) {
    if slots.current_key(names).is_none() {
        return;
    }
    let previous = slots.current_ocsp(names);
    let next = match ocsp::network_staple_fresh(cert_path, responder) {
        Some(bytes) if verify && !staple_verified(cert_path, &bytes) => {
            keep_time_valid(cert_path, previous)
        }
        Some(bytes) => Some(bytes),
        None => keep_time_valid(cert_path, previous),
    };
    slots.replace_ocsp(names, default, next);
}

fn keep_time_valid(cert_path: &Path, previous: Option<Vec<u8>>) -> Option<Vec<u8>> {
    let bytes = previous?;
    if ocsp::staple_expired(cert_path, &bytes) {
        None
    } else {
        Some(bytes)
    }
}

/// Фоновый цикл обновления файловых сертификатов профиля.
pub(crate) async fn run_staple_refresh(setup: TlsSetup, stop: tokio_util::sync::CancellationToken) {
    if setup.staples.is_empty() {
        return;
    }
    loop {
        let wait = setup.staple_refresh_wait();
        tokio::select! {
            () = stop.cancelled() => return,
            () = tokio::time::sleep(wait) => {}
        }
        if stop.is_cancelled() {
            return;
        }
        let setup = setup.clone();
        let _ = tokio::task::spawn_blocking(move || setup.refresh_staples_now()).await;
    }
}

impl std::fmt::Debug for TlsSetup {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("tls")
    }
}

impl TlsSetup {
    /// Конфиг рукопожатия: при активной TLS-ALPN-01 проверке выбирает `acme-tls/1`.
    pub(crate) fn handshake_config(
        &self,
        client_hello: rustls::server::ClientHello<'_>,
    ) -> Arc<ServerConfig> {
        if !self.acme_tls_alpn {
            return Arc::clone(&self.config);
        }
        let offered: Vec<&[u8]> = client_hello
            .alpn()
            .map(|protocols| protocols.collect())
            .unwrap_or_default();
        let wants_acme = offered.iter().any(|protocol| *protocol == b"acme-tls/1");
        if !wants_acme {
            return Arc::clone(&self.config);
        }
        let challenge = client_hello
            .server_name()
            .and_then(|name| self.slots.challenge(name));
        if challenge.is_some() {
            let mut config = (*self.config).clone();
            config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
            return Arc::new(config);
        }
        let http_overlap = offered.iter().any(|protocol| {
            self.http_alpn
                .iter()
                .any(|supported| supported.as_slice() == *protocol)
        });
        if http_overlap {
            let mut config = (*self.config).clone();
            config.alpn_protocols = self.http_alpn.clone();
            return Arc::new(config);
        }
        let mut config = (*self.config).clone();
        config.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        Arc::new(config)
    }
}

pub(crate) struct Identity {
    pub names: Vec<String>,
    pub default: bool,
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
    /// DER OCSP из `ssl_stapling_file`. `None` оставляет `CertifiedKey.ocsp` пустым.
    pub stapling: Option<Vec<u8>>,
}

/// Сетевой staple по AIA листа или по `ssl_stapling_responder`. Ошибка оставляет `None`.
pub(crate) fn network_staple(cert_path: &Path, responder: Option<&str>) -> Option<Vec<u8>> {
    ocsp::network_staple(cert_path, responder)
}

/// Файл важнее сети. Сеть только при `enabled`. При `verify` непроверенный staple отбрасывается.
/// Любая ошибка сети или проверки оставляет `None`.
pub(crate) fn resolve_staple(
    cert_path: &Path,
    file: Option<&[u8]>,
    enabled: bool,
    verify: bool,
    responder: Option<&str>,
) -> Option<Vec<u8>> {
    let bytes = if let Some(bytes) = file {
        bytes.to_vec()
    } else if enabled {
        network_staple(cert_path, responder)?
    } else {
        return None;
    };
    if verify && !staple_verified(cert_path, &bytes) {
        return None;
    }
    Some(bytes)
}

/// `true`, если staple — успешный OCSP для serial листа с подписью к издателю.
pub(crate) fn staple_verified(cert_path: &Path, staple: &[u8]) -> bool {
    ocsp::staple_verified(cert_path, staple)
}

/// Проверить OCSP клиентской цепочки. Любая ошибка даёт `false`.
pub(crate) async fn client_ocsp_ok(
    mode: ClientOcsp,
    end_entity: &[u8],
    intermediates: &[Vec<u8>],
    trust: &[Vec<u8>],
    now_unix: u64,
    responder: Option<&str>,
    cache: &OcspCache,
) -> bool {
    ocsp::client_ocsp_ok(
        mode,
        end_entity,
        intermediates,
        trust,
        now_unix,
        responder,
        cache,
    )
    .await
}

/// Зарегистрировать зону `ssl_ocsp_cache shared`. Одно имя с другим размером — ошибка.
pub(crate) fn ensure_client_ocsp_cache(name: &str, bytes: usize) -> Result<(), String> {
    ocsp::ensure_client_ocsp_cache(name, bytes)
}

/// `true`, если `ssl_ocsp_responder` — `http://` с непустым host.
pub(crate) fn ocsp_responder_url_ok(url: &str) -> bool {
    ocsp::responder_url_ok(url)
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
    /// Проверка OCSP клиентской цепочки. По умолчанию выключена.
    pub ocsp: ClientOcsp,
    /// URL `ssl_ocsp_responder`. `None` оставляет AIA сертификата.
    pub ocsp_responder: Option<String>,
    /// Кэш клиентского OCSP. По умолчанию выключен.
    pub ocsp_cache: OcspCache,
    /// PEM-список или одиночный DER CRL.
    pub crl: Option<std::path::PathBuf>,
    pub http2: bool,
    /// Явный список ALPN (stream `ssl_alpn`). `None` — прежний HTTP-выбор
    /// по флагу `http2`.
    pub alpn: Option<Vec<Vec<u8>>>,
    /// HTTP TCP listener обслуживает ACME TLS-ALPN-01 и объявляет `acme-tls/1`.
    pub acme_tls_alpn: bool,
    /// Сетевое обновление staple файловых сертификатов. Пусто, если сети нет.
    pub staple_refresh: Vec<NetworkStaple>,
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
            ocsp: ClientOcsp::Off,
            ocsp_responder: None,
            ocsp_cache: OcspCache::Off,
            crl: None,
            http2,
            alpn: None,
            acme_tls_alpn: false,
            staple_refresh: Vec::new(),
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
        let mut certified = certified_key(&identity.cert, &identity.key)?;
        certified.ocsp = identity.stapling.clone();
        let certified = Arc::new(certified);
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
        Some(b"acme-tls/1") => "acme-tls/1",
        Some(_) => "other",
        None => "none",
    }
}

#[cfg(test)]
mod stapling_file_tests {
    use super::*;

    #[test]
    fn build_copies_identity_stapling_onto_fallback_ocsp() {
        let dir = tempfile::tempdir().expect("temp pki");
        let key_pair = rcgen::KeyPair::generate().expect("stapling key");
        let params = rcgen::CertificateParams::new(vec!["localhost".to_string()])
            .expect("stapling cert params");
        let issued = params.self_signed(&key_pair).expect("stapling cert");
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, issued.pem()).expect("write stapling cert");
        std::fs::write(&key, key_pair.serialize_pem()).expect("write stapling key");
        let mut request = TlsRequest::new(true, true, None, false);
        request.identities = vec![Identity {
            names: vec!["localhost".to_string()],
            default: true,
            cert: cert.clone(),
            key: key.clone(),
            stapling: Some(vec![1, 2, 3]),
        }];
        let setup = build(request).expect("stapling");
        assert_eq!(setup.slots.fallback_ocsp(), Some(vec![1, 2, 3]));

        let mut request = TlsRequest::new(true, true, None, false);
        request.identities = vec![Identity {
            names: vec!["localhost".to_string()],
            default: true,
            cert,
            key,
            stapling: None,
        }];
        let setup = build(request).expect("empty stapling");
        assert_eq!(setup.slots.fallback_ocsp(), None);
    }
}
