//! Модульные тесты TLS (перенесены из старого `tls.rs` без изменения сценариев).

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
        stapling: None,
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
    let connector = TlsConnector::from(client(roots.clone(), &[&TLS12, &TLS13], &[b"h2"], None));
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

    let one =
        format!("{base} ssl_protocols TLSv1.2; ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384; }} }}");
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
    let tls13_config =
        format!("{base} ssl_protocols TLSv1.3; ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256; }} }}");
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
        stapling: None,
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
        stapling: None,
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
        stapling: None,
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
