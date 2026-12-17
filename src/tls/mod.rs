mod client;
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

pub(crate) struct Identity {
    pub names: Vec<String>,
    pub default: bool,
    pub cert: std::path::PathBuf,
    pub key: std::path::PathBuf,
    /// DER OCSP из `ssl_stapling_file`. `None` оставляет `CertifiedKey.ocsp` пустым.
    pub stapling: Option<Vec<u8>>,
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
    /// Явный список ALPN (stream `ssl_alpn`). `None` — прежний HTTP-выбор
    /// по флагу `http2`.
    pub alpn: Option<Vec<Vec<u8>>>,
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
            alpn: None,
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
        Some(_) => "other",
        None => "none",
    }
}

#[cfg(test)]
mod stapling_file_tests {
    use super::*;

    #[test]
    fn build_copies_identity_stapling_onto_fallback_ocsp() {
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let cert = root.join("tests/compat/fixtures/pki/cert.pem");
        let key = root.join("tests/compat/fixtures/pki/key.pem");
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
