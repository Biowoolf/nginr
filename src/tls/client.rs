//! Клиентский TLS-профиль HTTPS-апстрима и gRPC: версии, корни, SNI, mTLS, отключённая проверка сертификата.

use super::*;

/// Какой модуль nginx собирает клиентский TLS-профиль. От этого зависят
/// имена директив в диагностике (`proxy_ssl_*` / `grpc_ssl_*`).
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum TlsClientOwner {
    Proxy,
    Grpc,
    Stream,
    Mail,
}

impl TlsClientOwner {
    fn prefix(self) -> &'static str {
        match self {
            Self::Proxy => "proxy_ssl",
            Self::Grpc => "grpc_ssl",
            Self::Stream => "proxy_ssl",
            Self::Mail => "proxy_ssl",
        }
    }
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
    /// Точный TLS1.2-allowlist из `*_ssl_ciphers`; TLS1.3-наборы не сужаются.
    pub ciphers: Option<CipherPolicy>,
    /// `*_ssl_crl`: PEM-список или один DER-encoded CRL (только при verify on).
    pub crl: Option<PathBuf>,
    /// ALPN `h2` для gRPC, иначе `http/1.1` для обычного прокси.
    pub http2: bool,
    /// Явный список ALPN (stream `proxy_ssl_alpn`). `None` — прежний выбор
    /// по флагу `http2`.
    pub alpn: Option<Vec<Vec<u8>>>,
    pub owner: TlsClientOwner,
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

pub(super) static NEXT_CLIENT_PROFILE_ID: AtomicU64 = AtomicU64::new(1);

/// Литеральное DNS-имя или IP, пригодное для `ServerName` (без порта, схемы,
/// пути и переменных).
pub(crate) fn valid_client_name(text: &str) -> bool {
    ServerName::try_from(text.to_string()).is_ok()
}

pub(crate) fn build_client_profile(request: ClientTlsRequest) -> Result<TlsClientProfile, String> {
    let name = ServerName::try_from(request.name.clone()).map_err(|_| {
        format!(
            "{}_name: {:?} не DNS-имя и не IP",
            request.owner.prefix(),
            request.name
        )
    })?;
    let name_label = name.to_str().into_owned();
    let verify = request.verify;
    let mtls = request.client_cert.is_some();
    let config = build_client_config(&request)?;
    let id = NEXT_CLIENT_PROFILE_ID.fetch_add(1, Ordering::Relaxed);
    Ok(TlsClientProfile {
        config: Arc::new(config),
        name,
        name_label,
        verify,
        mtls,
        id,
    })
}

/// Общий конструктор rustls-конфигурации для HTTP-прокси и gRPC. Имя
/// проверяемого сервера здесь не фиксируется: gRPC раскрывает
/// `grpc_ssl_name` на каждый запрос, а профиль прокси хранит имя отдельно.
pub(crate) fn build_client_config(request: &ClientTlsRequest) -> Result<ClientConfig, String> {
    let prefix = request.owner.prefix();
    if request.client_cert.is_some() != request.client_key.is_some() {
        return Err(format!(
            "{prefix}_certificate и {prefix}_certificate_key задаются только вместе"
        ));
    }
    if !request.verify && request.trusted.is_some() {
        return Err(format!(
            "{prefix}_trusted_certificate несовместим с {prefix}_verify off"
        ));
    }
    if !request.verify && request.crl.is_some() {
        return Err(format!("{prefix}_crl несовместим с {prefix}_verify off"));
    }
    let versions: &[&SupportedProtocolVersion] = match (request.tls12, request.tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err(format!("{prefix}_protocols пуст")),
    };
    let provider = ring_provider();
    let provider = match &request.ciphers {
        Some(policy) => {
            let mut selected = (*provider).clone();
            let mut suites: Vec<_> = provider
                .cipher_suites
                .iter()
                .filter(|suite| suite.version() == &TLS13)
                .copied()
                .collect();
            for wanted in &policy.suites {
                let found = provider
                    .cipher_suites
                    .iter()
                    .find(|suite| suite.suite() == *wanted && suite.version() == &TLS12)
                    .copied()
                    .ok_or_else(|| format!("{prefix}_ciphers: {wanted:?} отсутствует в ring"))?;
                if !suites.contains(&found) {
                    suites.push(found);
                }
            }
            if suites.iter().all(|suite| suite.version() != &TLS12) {
                return Err(format!(
                    "{prefix}_ciphers не оставил ни одного TLS1.2-набора"
                ));
            }
            selected.cipher_suites = suites;
            Arc::new(selected)
        }
        None => provider,
    };
    let builder = ClientConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|_| format!("{prefix}_protocols не поддерживаются"))?;
    let builder = if request.verify {
        let roots = match &request.trusted {
            Some(path) => client_roots_named(path, &format!("{prefix}_trusted_certificate"))?,
            None => {
                let mut roots = RootCertStore::empty();
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
                roots
            }
        };
        match &request.crl {
            Some(path) => {
                let crls = load_crls_named(path, &format!("{prefix}_crl"))?;
                let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
                    Arc::new(roots),
                    Arc::clone(&provider),
                )
                .with_crls(crls)
                // fail-closed: как и для клиентских сертификатов на сервере,
                // просроченная CRL отвергается.
                .enforce_revocation_expiration()
                .build()
                .map_err(|_| format!("{prefix}_crl не принят"))?;
                builder.with_webpki_verifier(verifier)
            }
            None => builder.with_root_certificates(roots),
        }
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoCertificateVerification(Arc::clone(
                &provider,
            ))))
    };
    let mut config = match (&request.client_cert, &request.client_key) {
        (Some(cert), Some(key)) => {
            let certs = load_certs(cert, &format!("{prefix}_certificate"))?;
            let key = load_key(key, &format!("{prefix}_certificate_key"))?;
            builder.with_client_auth_cert(certs, key).map_err(|_| {
                format!(
                    "{prefix}_certificate/{prefix}_certificate_key: сертификат и ключ не совпадают или не приняты"
                )
            })?
        }
        _ => builder.with_no_client_auth(),
    };
    config.alpn_protocols = match &request.alpn {
        Some(protocols) => protocols.clone(),
        None if request.http2 => vec![b"h2".to_vec()],
        None => vec![b"http/1.1".to_vec()],
    };
    config.enable_sni = request.server_name;
    if !request.session_reuse {
        config.resumption = Resumption::disabled();
    }
    Ok(config)
}

/// `proxy_ssl_verify off`: принимает любой сертификат (без проверки цепочки,
/// имени, срока и отзыва), но всё равно проверяет подпись рукопожатия ключом
/// предъявленного листового сертификата. Повторяет пример `NoCertificateVerification`
/// из rustls; не использовать для `verify on`.
pub(super) struct NoCertificateVerification(Arc<CryptoProvider>);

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
