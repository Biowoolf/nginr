//! Клиентский TLS-профиль HTTPS-апстрима и gRPC: версии, корни, SNI, mTLS, отключённая проверка сертификата.

use super::*;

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

pub(super) static NEXT_CLIENT_PROFILE_ID: AtomicU64 = AtomicU64::new(1);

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
