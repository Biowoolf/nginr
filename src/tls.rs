use std::collections::HashMap;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{ClientConfig, Resumption};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use rustls::server::danger::ClientCertVerifier;
use rustls::server::{ClientHello, ResolvesServerCert, WebPkiClientVerifier};
use rustls::sign::CertifiedKey;
use rustls::version::{TLS12, TLS13};
use rustls::{
    DigitallySignedStruct, RootCertStore, ServerConfig, SignatureScheme, SupportedProtocolVersion,
};

#[derive(Clone)]
pub struct TlsSetup {
    pub(crate) config: Arc<ServerConfig>,
    pub(crate) slots: Arc<CertSlots>,
    /// Для этого listener настроена проверка клиентского сертификата.
    pub(crate) client_auth: bool,
    /// Один verifier на TCP и QUIC: оба протокола запрашивают и проверяют
    /// клиентский сертификат одинаково.
    pub(crate) client_verifier: Option<Arc<dyn ClientCertVerifier>>,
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
    pub http2: bool,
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
    finish(
        slots,
        request.tls12,
        request.tls13,
        request.client_ca.as_deref(),
        request.http2,
    )
}

pub(crate) fn build_waiting(
    tls12: bool,
    tls13: bool,
    client_ca: Option<&Path>,
    http2: bool,
) -> Result<TlsSetup, String> {
    finish(Arc::new(CertSlots::new()), tls12, tls13, client_ca, http2)
}

/// rustls только с TLSv1.3 и ALPN `h3`. Тот же набор сертификатов, что у TCP.
pub(crate) fn quic_rustls(setup: &TlsSetup) -> Result<ServerConfig, String> {
    let provider = ring_provider();
    let builder = ServerConfig::builder_with_provider(provider)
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

fn finish(
    slots: Arc<CertSlots>,
    tls12: bool,
    tls13: bool,
    client_ca: Option<&Path>,
    http2: bool,
) -> Result<TlsSetup, String> {
    let versions: &[&SupportedProtocolVersion] = match (tls12, tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("ssl_protocols пуст".into()),
    };
    let provider = ring_provider();
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(versions)
        .map_err(|_| "ssl_protocols не поддерживаются".to_string())?;
    let client_verifier = if let Some(path) = client_ca {
        let roots = client_roots(path)?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|_| "ssl_client_certificate не принят".to_string())?;
        Some(verifier)
    } else {
        None
    };
    let builder = match &client_verifier {
        Some(verifier) => builder.with_client_cert_verifier(Arc::clone(verifier)),
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_cert_resolver(Arc::new(NamedCerts {
        slots: Arc::clone(&slots),
    }));
    config.alpn_protocols = if http2 {
        vec![b"h2".to_vec(), b"http/1.1".to_vec()]
    } else {
        vec![b"http/1.1".to_vec()]
    };
    Ok(TlsSetup {
        config: Arc::new(config),
        slots,
        client_auth: client_verifier.is_some(),
        client_verifier,
    })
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
    use std::sync::Arc;
    use std::time::Duration;

    use rustls::client::ClientConfig;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    use rustls::version::{TLS12, TLS13};
    use rustls::RootCertStore;
    use rustls::SupportedProtocolVersion;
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
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["client.example".to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
        let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        Issued {
            der: CertificateDer::from(cert.der().to_vec()),
            key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        }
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
        let verified = crate::tls::build(crate::tls::TlsRequest {
            identities: vec![identity()],
            tls12: true,
            tls13: true,
            client_ca: Some(ca_path),
            http2: true,
        })
        .unwrap();
        assert!(verified.client_auth);
        assert!(verified.client_verifier.is_some());
        let quic = super::quic_rustls(&verified).unwrap();
        assert_eq!(quic.alpn_protocols, vec![b"h3".to_vec()]);
        assert_eq!(quic.max_early_data_size, 0);

        let plain = crate::tls::build(crate::tls::TlsRequest {
            identities: vec![identity()],
            tls12: true,
            tls13: true,
            client_ca: None,
            http2: false,
        })
        .unwrap();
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
}
