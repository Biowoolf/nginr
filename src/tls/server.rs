//! Серверный TLS-профиль: сборка rustls `ServerConfig`, загрузка сертификатов/ключей, SNI-resolver, клиентский verifier, CRL, ciphers и curves.

use super::*;
use rustls::client::danger::HandshakeSignatureValid;
use rustls::server::danger::ClientCertVerified;
use rustls::{DistinguishedName, Error as TlsError};

pub(crate) struct CertSlots {
    keys: Mutex<HashMap<String, Arc<CertifiedKey>>>,
    fallback: Mutex<Option<Arc<CertifiedKey>>>,
    /// Сертификаты TLS-ALPN-01 по SNI. Не попадают в обычные слоты HTTPS.
    challenges: Mutex<HashMap<String, Arc<CertifiedKey>>>,
}

impl CertSlots {
    pub(super) fn new() -> Self {
        Self {
            keys: Mutex::new(HashMap::new()),
            fallback: Mutex::new(None),
            challenges: Mutex::new(HashMap::new()),
        }
    }

    pub(crate) fn post_challenge(&self, name: &str, key: Arc<CertifiedKey>) {
        let mut challenges = self
            .challenges
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        challenges.insert(name.to_ascii_lowercase(), key);
    }

    pub(crate) fn clear_challenge(&self, name: &str) {
        let mut challenges = self
            .challenges
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        challenges.remove(&name.to_ascii_lowercase());
    }

    pub(crate) fn challenge(&self, name: &str) -> Option<Arc<CertifiedKey>> {
        let challenges = self
            .challenges
            .lock()
            .unwrap_or_else(|err| err.into_inner());
        challenges.get(&name.to_ascii_lowercase()).cloned()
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

    #[allow(dead_code)] // вызывается только из тестов
    pub(crate) fn fallback_ocsp(&self) -> Option<Vec<u8>> {
        self.fallback
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .as_ref()
            .and_then(|key| key.ocsp.clone())
    }

    pub(crate) fn current_key(&self, names: &[String]) -> Option<Arc<CertifiedKey>> {
        let keys = self.keys.lock().unwrap_or_else(|err| err.into_inner());
        for name in names {
            if let Some(key) = keys.get(&name.to_ascii_lowercase()) {
                return Some(Arc::clone(key));
            }
        }
        self.fallback
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    pub(crate) fn current_ocsp(&self, names: &[String]) -> Option<Vec<u8>> {
        self.current_key(names).and_then(|key| key.ocsp.clone())
    }

    /// Подменить staple у уже установленного ключа. Следующее рукопожатие видит новые байты.
    pub(crate) fn replace_ocsp(&self, names: &[String], default: bool, ocsp: Option<Vec<u8>>) {
        let Some(current) = self.current_key(names) else {
            return;
        };
        let mut next = CertifiedKey::new(current.cert.clone(), Arc::clone(&current.key));
        next.ocsp = ocsp;
        let next = Arc::new(next);
        self.install(names, next, default);
    }
}

pub(super) const MAX_PEM_BYTES: u64 = 1024 * 1024;

pub(super) fn finish(slots: Arc<CertSlots>, request: TlsRequest) -> Result<TlsSetup, String> {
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
    if let OcspCache::Shared { name, bytes } = &request.ocsp_cache {
        ensure_client_ocsp_cache(name, *bytes)?;
    }
    let client_verifier = build_client_verifier(&request, Arc::clone(&provider))?;
    let builder = match &client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(Arc::clone(verifier)),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(NamedCerts {
        slots: Arc::clone(&slots),
    }));
    let mut alpn_protocols = match &request.alpn {
        Some(protocols) => protocols.clone(),
        None if request.http2 => vec![b"h2".to_vec(), b"http/1.1".to_vec()],
        None => vec![b"http/1.1".to_vec()],
    };
    let http_alpn = alpn_protocols.clone();
    if request.acme_tls_alpn && request.alpn.is_none() {
        alpn_protocols.push(b"acme-tls/1".to_vec());
    }
    config.alpn_protocols = alpn_protocols;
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
        acme_tls_alpn: request.acme_tls_alpn && request.alpn.is_none(),
        http_alpn,
        staples: request.staple_refresh,
    })
}

pub(super) fn server_provider(request: &TlsRequest) -> Result<Arc<CryptoProvider>, String> {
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

pub(super) fn build_client_verifier(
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
        if request.ocsp != ClientOcsp::Off {
            return Err("ssl_ocsp без ssl_verify_client on|optional".into());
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
    if request.ocsp == ClientOcsp::Off {
        return Ok(Some(verifier));
    }
    let mut trust = Vec::new();
    if let Some(path) = &request.client_ca {
        for cert in load_certs(path, "ssl_client_certificate")? {
            trust.push(cert.as_ref().to_vec());
        }
    }
    if let Some(path) = &request.trusted_ca {
        for cert in load_certs(path, "ssl_trusted_certificate")? {
            trust.push(cert.as_ref().to_vec());
        }
    }
    Ok(Some(Arc::new(OcspClientVerifier {
        inner: verifier,
        mode: request.ocsp,
        trust,
        responder: request.ocsp_responder.clone(),
        cache: request.ocsp_cache.clone(),
    })))
}

struct OcspClientVerifier {
    inner: Arc<dyn ClientCertVerifier>,
    mode: ClientOcsp,
    trust: Vec<Vec<u8>>,
    responder: Option<String>,
    cache: OcspCache,
}

impl std::fmt::Debug for OcspClientVerifier {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("ocsp-client")
    }
}

impl ClientCertVerifier for OcspClientVerifier {
    fn offer_client_auth(&self) -> bool {
        self.inner.offer_client_auth()
    }

    fn client_auth_mandatory(&self) -> bool {
        self.inner.client_auth_mandatory()
    }

    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        self.inner.root_hint_subjects()
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        let verified = self
            .inner
            .verify_client_cert(end_entity, intermediates, now)?;
        let chain: Vec<Vec<u8>> = intermediates
            .iter()
            .map(|cert| cert.as_ref().to_vec())
            .collect();
        if !client_ocsp_ok(
            self.mode,
            end_entity.as_ref(),
            &chain,
            &self.trust,
            now.as_secs(),
            self.responder.as_deref(),
            &self.cache,
        ) {
            return Err(TlsError::InvalidCertificate(
                rustls::CertificateError::UnknownRevocationStatus,
            ));
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }

    fn requires_raw_public_keys(&self) -> bool {
        self.inner.requires_raw_public_keys()
    }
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

pub(super) fn certified_key(cert_path: &Path, key_path: &Path) -> Result<CertifiedKey, String> {
    let certs = load_certs(cert_path, "ssl_certificate")?;
    let key = load_key(key_path, "ssl_certificate_key")?;
    let signing = rustls::crypto::ring::sign::any_supported_type(&key)
        .map_err(|_| format!("ssl_certificate_key не принят: {}", key_path.display()))?;
    Ok(CertifiedKey::new(certs, signing))
}

pub(super) fn client_roots(path: &Path) -> Result<RootCertStore, String> {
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

pub(super) fn load_certs(path: &Path, name: &str) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = read_limited(path, name)?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{name} не разобран: {}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("{name} пуст: {}", path.display()));
    }
    Ok(certs)
}

pub(super) fn load_key(path: &Path, name: &str) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_limited(path, name)?;
    PrivateKeyDer::from_pem_slice(&bytes)
        .map_err(|_| format!("{name} не разобран: {}", path.display()))
}

pub(super) fn read_limited(path: &Path, name: &str) -> Result<Vec<u8>, String> {
    let meta =
        std::fs::metadata(path).map_err(|_| format!("{name}: нет файла {}", path.display()))?;
    if meta.len() > MAX_PEM_BYTES {
        return Err(format!("{name}: файл больше 1 МиБ"));
    }
    std::fs::read(path).map_err(|_| format!("{name}: нет файла {}", path.display()))
}

pub(super) fn client_roots_named(path: &Path, name: &str) -> Result<RootCertStore, String> {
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

pub(super) fn load_crls(path: &Path) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    load_crls_named(path, "ssl_crl")
}

pub(super) fn load_crls_named(
    path: &Path,
    name: &str,
) -> Result<Vec<CertificateRevocationListDer<'static>>, String> {
    let bytes = read_limited(path, name)?;
    if bytes.is_empty() {
        return Err(format!("{name} пуст: {}", path.display()));
    }
    let pem = CertificateRevocationListDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("{name} не разобран: {}", path.display()))?;
    if !pem.is_empty() {
        return Ok(pem);
    }
    // Не-PEM файл считается одним DER-encoded CRL. Проверку DER и подписи
    // выполняет WebPkiClientVerifier::build().
    Ok(vec![CertificateRevocationListDer::from(bytes.clone())])
}

pub(super) struct NamedCerts {
    pub(super) slots: Arc<CertSlots>,
}

impl std::fmt::Debug for NamedCerts {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("сертификаты")
    }
}

pub(super) fn hello_offers(client_hello: &ClientHello<'_>, wanted: &[u8]) -> bool {
    client_hello
        .alpn()
        .map(|mut protocols| protocols.any(|protocol| protocol == wanted))
        .unwrap_or(false)
}

impl ResolvesServerCert for NamedCerts {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // QUIC предлагает h3; TLS-ALPN-01 только для TCP ClientHello с acme-tls/1.
        if hello_offers(&client_hello, b"acme-tls/1") && !hello_offers(&client_hello, b"h3") {
            if let Some(name) = client_hello.server_name() {
                if let Some(key) = self.slots.challenge(name) {
                    return Some(key);
                }
            }
        }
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
