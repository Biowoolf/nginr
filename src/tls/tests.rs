//! Модульные тесты TLS (перенесены из старого `tls.rs` без изменения сценариев).

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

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
            "http { server { listen 127.0.0.1:9; return 301 https://$no_such_var; } }\n",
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

fn der_len(len: usize) -> Vec<u8> {
    if len < 128 {
        vec![len as u8]
    } else if len < 256 {
        vec![0x81, len as u8]
    } else {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    }
}

fn der_tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag];
    out.extend_from_slice(&der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn aia_ocsp_extension(url: &str) -> rcgen::CustomExtension {
    let method = [0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01];
    let uri = der_tlv(0x86, url.as_bytes());
    let mut access = Vec::new();
    access.extend_from_slice(&method);
    access.extend_from_slice(&uri);
    let access = der_tlv(0x30, &access);
    let aia = der_tlv(0x30, &access);
    rcgen::CustomExtension::from_oid_content(&[1, 3, 6, 1, 5, 5, 7, 1, 1], aia)
}

struct OcspMaterial {
    cert: std::path::PathBuf,
    key: std::path::PathBuf,
    ca_der: CertificateDer<'static>,
    ca_key: rcgen::KeyPair,
}

fn write_ocsp_chain(dir: &Path, ocsp_url: &str) -> OcspMaterial {
    write_ocsp_chain_aia(dir, Some(ocsp_url))
}

fn write_ocsp_chain_aia(dir: &Path, ocsp_url: Option<&str>) -> OcspMaterial {
    let mut ca_params = rcgen::CertificateParams::new(vec!["ocsp-ca.test".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    if let Some(ocsp_url) = ocsp_url {
        leaf_params
            .custom_extensions
            .push(aia_ocsp_extension(ocsp_url));
    }
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();
    let cert = dir.join("ocsp-cert.pem");
    let key = dir.join("ocsp-key.pem");
    std::fs::write(&cert, format!("{}{}", leaf.pem(), ca_cert.pem())).unwrap();
    std::fs::write(&key, leaf_key.serialize_pem()).unwrap();
    OcspMaterial {
        cert,
        key,
        ca_der: CertificateDer::from(ca_cert.der().to_vec()),
        ca_key,
    }
}

fn der_seq(content: &[u8]) -> Vec<u8> {
    der_tlv(0x30, content)
}

fn der_octet(content: &[u8]) -> Vec<u8> {
    der_tlv(0x04, content)
}

fn der_int(content: &[u8]) -> Vec<u8> {
    let mut bytes = content;
    while bytes.len() > 1 && bytes[0] == 0 && bytes[1] & 0x80 == 0 {
        bytes = &bytes[1..];
    }
    if bytes.is_empty() {
        return der_tlv(0x02, &[0]);
    }
    if bytes[0] & 0x80 != 0 {
        let mut padded = Vec::with_capacity(bytes.len() + 1);
        padded.push(0);
        padded.extend_from_slice(bytes);
        return der_tlv(0x02, &padded);
    }
    der_tlv(0x02, bytes)
}

fn der_bit_string(content: &[u8]) -> Vec<u8> {
    let mut body = vec![0];
    body.extend_from_slice(content);
    der_tlv(0x03, &body)
}

fn sha1(data: &[u8]) -> Vec<u8> {
    ring::digest::digest(&ring::digest::SHA1_FOR_LEGACY_USE_ONLY, data)
        .as_ref()
        .to_vec()
}

fn signed_good_ocsp(material: &OcspMaterial) -> Vec<u8> {
    use x509_parser::pem::Pem;

    let pem = std::fs::read(&material.cert).unwrap();
    let mut ders = Vec::new();
    for item in Pem::iter_from_buffer(&pem) {
        let item = item.unwrap();
        if item.label == "CERTIFICATE" {
            ders.push(item.contents);
        }
    }
    signed_ocsp_for(&ders[0], &ders[1], &material.ca_key, true)
}

fn signed_good_ocsp_times(
    material: &OcspMaterial,
    this_update: &[u8],
    next_update: Option<&[u8]>,
) -> Vec<u8> {
    use x509_parser::pem::Pem;

    let pem = std::fs::read(&material.cert).unwrap();
    let mut ders = Vec::new();
    for item in Pem::iter_from_buffer(&pem) {
        let item = item.unwrap();
        if item.label == "CERTIFICATE" {
            ders.push(item.contents);
        }
    }
    signed_ocsp_for_times(
        &ders[0],
        &ders[1],
        &material.ca_key,
        true,
        this_update,
        next_update,
    )
}

fn unix_now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn ocsp_generalized_time(unix: u64) -> Vec<u8> {
    let days = (unix / 86400) as i64;
    let tod = (unix % 86400) as u32;
    let hour = tod / 3600;
    let minute = (tod % 3600) / 60;
    let second = tod % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}{hour:02}{minute:02}{second:02}Z").into_bytes()
}

fn civil_from_days(days: i64) -> (i32, u32, u32) {
    let z = days + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = (z - era * 146097) as u32;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i32 + era as i32 * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { y + 1 } else { y };
    (year, month, day)
}

fn signed_ocsp_for(
    leaf_der: &[u8],
    issuer_der: &[u8],
    signer: &rcgen::KeyPair,
    good: bool,
) -> Vec<u8> {
    signed_ocsp_for_times(leaf_der, issuer_der, signer, good, b"20260101000000Z", None)
}

fn signed_ocsp_for_times(
    leaf_der: &[u8],
    issuer_der: &[u8],
    signer: &rcgen::KeyPair,
    good: bool,
    this_update: &[u8],
    next_update: Option<&[u8]>,
) -> Vec<u8> {
    use x509_parser::certificate::X509Certificate;
    use x509_parser::prelude::FromDer;

    let (_, leaf) = X509Certificate::from_der(leaf_der).unwrap();
    let (_, issuer) = X509Certificate::from_der(issuer_der).unwrap();
    let sha1_alg = der_seq(&[0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00]);
    let mut cert_id = Vec::new();
    cert_id.extend_from_slice(&sha1_alg);
    cert_id.extend_from_slice(&der_octet(&sha1(issuer.subject().as_raw())));
    cert_id.extend_from_slice(&der_octet(&sha1(
        issuer.public_key().subject_public_key.data.as_ref(),
    )));
    cert_id.extend_from_slice(&der_int(leaf.raw_serial()));
    let mut single = Vec::new();
    single.extend_from_slice(&der_seq(&cert_id));
    if good {
        single.extend_from_slice(&[0x80, 0x00]);
    } else {
        let revoked = der_tlv(0x18, b"20260101000000Z");
        single.extend_from_slice(&der_tlv(0xa1, &revoked));
    }
    single.extend_from_slice(&der_tlv(0x18, this_update));
    if let Some(next_update) = next_update {
        single.extend_from_slice(&der_tlv(0xa0, &der_tlv(0x18, next_update)));
    }
    let responses = der_seq(&der_seq(&single));
    let mut tbs_body = Vec::new();
    tbs_body.extend_from_slice(&der_tlv(0xa1, issuer.subject().as_raw()));
    tbs_body.extend_from_slice(&der_tlv(0x18, b"20260101000000Z"));
    tbs_body.extend_from_slice(&responses);
    let tbs = der_seq(&tbs_body);
    let rng = ring::rand::SystemRandom::new();
    let pair = ring::signature::EcdsaKeyPair::from_pkcs8(
        &ring::signature::ECDSA_P384_SHA384_ASN1_SIGNING,
        signer.serialized_der(),
        &rng,
    )
    .unwrap();
    let signature = pair.sign(&rng, &tbs).unwrap();
    let ecdsa_alg = der_seq(&[0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x03]);
    let mut basic_body = Vec::new();
    basic_body.extend_from_slice(&tbs);
    basic_body.extend_from_slice(&ecdsa_alg);
    basic_body.extend_from_slice(&der_bit_string(signature.as_ref()));
    let basic = der_seq(&basic_body);
    let mut response_bytes = Vec::new();
    response_bytes.extend_from_slice(&[
        0x06, 0x09, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x01, 0x01,
    ]);
    response_bytes.extend_from_slice(&der_octet(&basic));
    let mut ocsp_body = Vec::new();
    ocsp_body.extend_from_slice(&[0x0a, 0x01, 0x00]);
    ocsp_body.extend_from_slice(&der_tlv(0xa0, &der_seq(&response_bytes)));
    der_seq(&ocsp_body)
}

struct OcspResponder {
    port: u16,
    hits: Arc<AtomicUsize>,
    saw_ocsp: Arc<AtomicBool>,
    body: Arc<std::sync::Mutex<Vec<u8>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl OcspResponder {
    fn spawn(body: Vec<u8>) -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        Self::serve(listener, body)
    }

    fn serve(listener: std::net::TcpListener, body: Vec<u8>) -> Self {
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let hits = Arc::new(AtomicUsize::new(0));
        let saw_ocsp = Arc::new(AtomicBool::new(false));
        let body = Arc::new(std::sync::Mutex::new(body));
        let stop = Arc::new(AtomicBool::new(false));
        let hits_t = Arc::clone(&hits);
        let saw_t = Arc::clone(&saw_ocsp);
        let body_t = Arc::clone(&body);
        let stop_t = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let mut buf = Vec::new();
                        let mut tmp = [0u8; 512];
                        loop {
                            match std::io::Read::read(&mut stream, &mut tmp) {
                                Ok(0) => break,
                                Ok(n) => {
                                    buf.extend_from_slice(&tmp[..n]);
                                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                                        break;
                                    }
                                }
                                Err(_) => break,
                            }
                        }
                        let text = String::from_utf8_lossy(&buf).to_ascii_lowercase();
                        if text.contains("content-type: application/ocsp-request")
                            && text.starts_with("post ")
                        {
                            saw_t.store(true, Ordering::SeqCst);
                        }
                        hits_t.fetch_add(1, Ordering::SeqCst);
                        let body = body_t.lock().unwrap_or_else(|err| err.into_inner()).clone();
                        let mut response = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/ocsp-response\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        )
                        .into_bytes();
                        response.extend_from_slice(&body);
                        let _ = std::io::Write::write_all(&mut stream, &response);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            port,
            hits,
            saw_ocsp,
            body,
            stop,
            thread: Some(thread),
        }
    }

    fn set_body(&self, body: Vec<u8>) {
        *self.body.lock().unwrap_or_else(|err| err.into_inner()) = body;
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/ocsp", self.port)
    }
}

impl Drop for OcspResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn ocsp_server_text(material: &OcspMaterial, extra: &str, public: &Path) -> String {
    format!(
        "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; {extra} root \"{}\"; }} }}\n",
        slash(&material.cert),
        slash(&material.key),
        slash(public)
    )
}

#[test]
fn ssl_stapling_on_fetches_http_ocsp_and_installs_staple() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "STAPLE").unwrap();
    let staple = b"ocsp-staple-bytes-1".to_vec();
    let responder = OcspResponder::spawn(staple.clone());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let text = ocsp_server_text(&material, "ssl_stapling on;", &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert!(responder.saw_ocsp.load(Ordering::SeqCst));
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[tokio::test]
async fn ssl_stapling_on_closed_responder_still_serves_https() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OPEN").unwrap();
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = closed.local_addr().unwrap().port();
    drop(closed);
    let material = write_ocsp_chain(dir.path(), &format!("http://127.0.0.1:{port}/ocsp"));
    let text = ocsp_server_text(&material, "ssl_stapling on;", &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, &text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
    let running = Running::boot(&text).await;
    let body = tls_get(
        client(
            trust(&material.ca_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            None,
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("OPEN"), "{body}");
    running.stop().await;
}

#[test]
fn ssl_stapling_off_does_not_contact_responder() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"unused".to_vec());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let text = ocsp_server_text(&material, "ssl_stapling off;", &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_file_wins_over_network_when_stapling_on() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"from-network".to_vec());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let staple_path = dir.path().join("staple.der");
    std::fs::write(&staple_path, [9, 8, 7, 6]).unwrap();
    let extra = format!(
        "ssl_stapling on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(vec![9, 8, 7, 6])
    );
}

#[test]
fn ssl_stapling_verify_on_installs_signed_network_staple() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let material = write_ocsp_chain(dir.path(), &format!("http://127.0.0.1:{port}/ocsp"));
    let staple = signed_good_ocsp(&material);
    let responder = OcspResponder::serve(listener, staple.clone());
    let text = ocsp_server_text(
        &material,
        "ssl_stapling on; ssl_stapling_verify on;",
        &public,
    );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_verify_rejects_issuer_with_same_dn_but_wrong_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut ca_params = rcgen::CertificateParams::new(vec!["ocsp-ca.test".to_string()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let fake_params = ca_params.clone();
    let fake_key = rcgen::KeyPair::generate().unwrap();
    let fake_cert = fake_params.self_signed(&fake_key).unwrap();

    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let mut leaf_params = rcgen::CertificateParams::new(vec!["localhost".to_string()]).unwrap();
    leaf_params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
    let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

    let fake_der = CertificateDer::from(fake_cert.der().to_vec());
    let this_update = ocsp_generalized_time(unix_now_secs());
    let fake_staple = signed_ocsp_for_times(
        leaf.der().as_ref(),
        fake_der.as_ref(),
        &fake_key,
        true,
        &this_update,
        None,
    );
    let cert_path = dir.path().join("fake-chain.pem");
    std::fs::write(
        &cert_path,
        format!("{}{}{}", leaf.pem(), fake_cert.pem(), ca_cert.pem()),
    )
    .unwrap();
    assert!(!super::staple_verified(&cert_path, &fake_staple));
}

#[test]
fn ssl_stapling_verify_on_rejects_garbage_network_staple() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"ocsp-staple-bytes-1".to_vec());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let text = ocsp_server_text(
        &material,
        "ssl_stapling on; ssl_stapling_verify on;",
        &public,
    );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_verify_off_keeps_dummy_network_staple() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let staple = b"ocsp-staple-bytes-1".to_vec();
    let responder = OcspResponder::spawn(staple.clone());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let text = ocsp_server_text(
        &material,
        "ssl_stapling on; ssl_stapling_verify off;",
        &public,
    );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_verify_on_installs_signed_stapling_file() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let staple = signed_good_ocsp(&material);
    let staple_path = dir.path().join("good-staple.der");
    std::fs::write(&staple_path, &staple).unwrap();
    let extra = format!(
        "ssl_stapling_verify on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_verify_on_rejects_bad_stapling_file() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let staple_path = dir.path().join("bad-staple.der");
    std::fs::write(&staple_path, b"not-an-ocsp-response").unwrap();
    let extra = format!(
        "ssl_stapling_verify on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_verify_on_installs_past_this_update_without_next_update() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let this_update = ocsp_generalized_time(unix_now_secs().saturating_sub(3600));
    let staple = signed_good_ocsp_times(&material, &this_update, None);
    let staple_path = dir.path().join("past-this.der");
    std::fs::write(&staple_path, &staple).unwrap();
    let extra = format!(
        "ssl_stapling_verify on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_verify_on_rejects_future_this_update_network() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let material = write_ocsp_chain(dir.path(), &format!("http://127.0.0.1:{port}/ocsp"));
    let this_update = ocsp_generalized_time(unix_now_secs().saturating_add(3600));
    let staple = signed_good_ocsp_times(&material, &this_update, None);
    let responder = OcspResponder::serve(listener, staple);
    let text = ocsp_server_text(
        &material,
        "ssl_stapling on; ssl_stapling_verify on;",
        &public,
    );
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_verify_on_rejects_future_this_update_file() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let this_update = ocsp_generalized_time(unix_now_secs().saturating_add(3600));
    let staple = signed_good_ocsp_times(&material, &this_update, None);
    let staple_path = dir.path().join("future-this.der");
    std::fs::write(&staple_path, &staple).unwrap();
    let extra = format!(
        "ssl_stapling_verify on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_verify_on_rejects_past_next_update() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let now = unix_now_secs();
    let this_update = ocsp_generalized_time(now.saturating_sub(3600));
    let next_update = ocsp_generalized_time(now.saturating_sub(60));
    let staple = signed_good_ocsp_times(&material, &this_update, Some(&next_update));
    let staple_path = dir.path().join("past-next.der");
    std::fs::write(&staple_path, &staple).unwrap();
    let extra = format!(
        "ssl_stapling_verify on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_verify_on_installs_future_next_update() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let now = unix_now_secs();
    let this_update = ocsp_generalized_time(now.saturating_sub(60));
    let next_update = ocsp_generalized_time(now.saturating_add(3600));
    let staple = signed_good_ocsp_times(&material, &this_update, Some(&next_update));
    let staple_path = dir.path().join("future-next.der");
    std::fs::write(&staple_path, &staple).unwrap();
    let extra = format!(
        "ssl_stapling_verify on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_verify_off_keeps_expired_next_update() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let material = write_ocsp_chain(dir.path(), "http://127.0.0.1:9/ocsp");
    let now = unix_now_secs();
    let this_update = ocsp_generalized_time(now.saturating_sub(3600));
    let next_update = ocsp_generalized_time(now.saturating_sub(60));
    let staple = signed_good_ocsp_times(&material, &this_update, Some(&next_update));
    let staple_path = dir.path().join("expired-next.der");
    std::fs::write(&staple_path, &staple).unwrap();
    let extra = format!(
        "ssl_stapling_verify off; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_responder_fetches_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let staple = b"ocsp-override-bytes".to_vec();
    let responder = OcspResponder::spawn(staple.clone());
    let material = write_ocsp_chain_aia(dir.path(), None);
    let extra = format!(
        "ssl_stapling on; ssl_stapling_responder {};",
        responder.url()
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert!(responder.saw_ocsp.load(Ordering::SeqCst));
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

#[test]
fn ssl_stapling_responder_overrides_leaf_aia() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let aia = OcspResponder::spawn(b"from-aia".to_vec());
    let override_body = b"from-override".to_vec();
    let override_responder = OcspResponder::spawn(override_body.clone());
    let material = write_ocsp_chain(dir.path(), &aia.url());
    let extra = format!(
        "ssl_stapling on; ssl_stapling_responder {};",
        override_responder.url()
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(aia.hits.load(Ordering::SeqCst), 0);
    assert_eq!(override_responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(override_body)
    );
}

#[test]
fn ssl_stapling_file_wins_over_stapling_responder() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"from-override".to_vec());
    let material = write_ocsp_chain_aia(dir.path(), None);
    let staple_path = dir.path().join("staple.der");
    std::fs::write(&staple_path, [9, 8, 7, 6]).unwrap();
    let extra = format!(
        "ssl_stapling on; ssl_stapling_responder {}; ssl_stapling_file \"{}\";",
        responder.url(),
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(vec![9, 8, 7, 6])
    );
}

#[test]
fn ssl_stapling_off_does_not_contact_stapling_responder() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"unused".to_vec());
    let material = write_ocsp_chain_aia(dir.path(), None);
    let extra = format!(
        "ssl_stapling off; ssl_stapling_responder {};",
        responder.url()
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(config.tls.as_ref().unwrap().slots.fallback_ocsp(), None);
}

#[test]
fn ssl_stapling_verify_on_installs_signed_override_staple() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let material = write_ocsp_chain_aia(dir.path(), None);
    let staple = signed_good_ocsp(&material);
    let responder = OcspResponder::serve(listener, staple.clone());
    let extra = format!(
        "ssl_stapling on; ssl_stapling_verify on; ssl_stapling_responder http://127.0.0.1:{port}/ocsp;"
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple)
    );
}

async fn boot_loaded(config: crate::config::Config) -> Running {
    let server = Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    let shutdown = CancellationToken::new();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        server.serve(token).await.unwrap();
    });
    Running {
        addrs,
        shutdown,
        task,
    }
}

#[tokio::test]
async fn ssl_stapling_refresh_replaces_network_staple() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "STAPLE").unwrap();
    let first = b"ocsp-staple-bytes-a".to_vec();
    let second = b"ocsp-staple-bytes-b".to_vec();
    let responder = OcspResponder::spawn(first.clone());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let text = ocsp_server_text(&material, "ssl_stapling on;", &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 1);
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(first)
    );
    let tls = config.tls.clone().unwrap();
    let running = boot_loaded(config).await;
    responder.set_body(second.clone());
    tls.refresh_staples_now();
    assert!(responder.hits.load(Ordering::SeqCst) >= 2);
    assert_eq!(tls.slots.fallback_ocsp(), Some(second));
    running.stop().await;
}

#[tokio::test]
async fn ssl_stapling_file_refresh_does_not_contact_network() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"network-staple".to_vec());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let staple_path = dir.path().join("staple.der");
    std::fs::write(&staple_path, [9u8, 8, 7, 6]).unwrap();
    let extra = format!(
        "ssl_stapling on; ssl_stapling_file \"{}\";",
        slash(&staple_path)
    );
    let text = ocsp_server_text(&material, &extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    let tls = config.tls.clone().unwrap();
    let running = boot_loaded(config).await;
    tls.refresh_staples_now();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(tls.slots.fallback_ocsp(), Some(vec![9, 8, 7, 6]));
    running.stop().await;
}

#[tokio::test]
async fn ssl_stapling_off_refresh_does_not_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    let responder = OcspResponder::spawn(b"unused".to_vec());
    let material = write_ocsp_chain(dir.path(), &responder.url());
    let text = ocsp_server_text(&material, "ssl_stapling off;", &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    let tls = config.tls.clone().unwrap();
    let running = boot_loaded(config).await;
    tls.refresh_staples_now();
    assert_eq!(responder.hits.load(Ordering::SeqCst), 0);
    assert_eq!(tls.slots.fallback_ocsp(), None);
    running.stop().await;
}

#[tokio::test]
async fn ssl_stapling_refresh_verify_keeps_valid_staple_and_serves() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "KEEP").unwrap();
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let material = write_ocsp_chain(dir.path(), &format!("http://127.0.0.1:{port}/ocsp"));
    let now = unix_now_secs();
    let this_update = ocsp_generalized_time(now.saturating_sub(60));
    let next_update = ocsp_generalized_time(now + 3600);
    let staple = signed_good_ocsp_times(&material, &this_update, Some(&next_update));
    let responder = OcspResponder::serve(listener, staple.clone());
    let extra = "ssl_stapling on; ssl_stapling_verify on;";
    let text = ocsp_server_text(&material, extra, &public);
    let path = dir.path().join("nginx.conf");
    std::fs::write(&path, text).unwrap();
    let config = load(&path).unwrap();
    assert_eq!(
        config.tls.as_ref().unwrap().slots.fallback_ocsp(),
        Some(staple.clone())
    );
    let tls = config.tls.clone().unwrap();
    let running = boot_loaded(config).await;
    responder.set_body(b"not-a-valid-ocsp-response".to_vec());
    tls.refresh_staples_now();
    assert_eq!(tls.slots.fallback_ocsp(), Some(staple));
    let body = tls_get(
        client(
            trust(&material.ca_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            None,
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("KEEP"), "{body}");
    running.stop().await;
}

fn issue_client_aia(
    ca_params: &rcgen::CertificateParams,
    ca_key: &rcgen::KeyPair,
    ocsp_url: Option<&str>,
) -> Issued {
    let key = rcgen::KeyPair::generate().unwrap();
    let mut params = rcgen::CertificateParams::new(vec!["client.example".to_string()]).unwrap();
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    if let Some(url) = ocsp_url {
        params.custom_extensions.push(aia_ocsp_extension(url));
    }
    let issuer = rcgen::Issuer::from_params(ca_params, ca_key);
    let cert = params.signed_by(&key, &issuer).unwrap();
    Issued {
        der: CertificateDer::from(cert.der().to_vec()),
        key: PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    }
}

fn ocsp_mtls_text(
    server_cert: &Path,
    server_key: &Path,
    ca: &Path,
    extra: &str,
    public: &Path,
) -> String {
    format!(
        "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_client_certificate \"{}\"; {extra} root \"{}\"; }} }}\n",
        slash(server_cert),
        slash(server_key),
        slash(ca),
        slash(public)
    )
}

fn pem_first_der(path: &Path) -> Vec<u8> {
    use x509_parser::pem::Pem;
    let pem = std::fs::read(path).unwrap();
    Pem::iter_from_buffer(&pem)
        .next()
        .unwrap()
        .unwrap()
        .contents
}

fn bind_ocsp_listener() -> (std::net::TcpListener, String) {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, format!("http://127.0.0.1:{port}/ocsp"))
}

fn write_localhost_pair(
    dir: &Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    CertificateDer<'static>,
) {
    let (cert_pem, key_pem, server_der) = localhost_material();
    let server_cert = dir.join("cert.pem");
    let server_key = dir.join("key.pem");
    std::fs::write(&server_cert, cert_pem).unwrap();
    std::fs::write(&server_key, key_pem).unwrap();
    (server_cert, server_key, server_der)
}

#[tokio::test]
async fn ssl_ocsp_leaf_accepts_signed_good_client_status() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPLEAF").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_leaf_ca");
    let ca_der = pem_first_der(&ca_path);
    let (listener, url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    let responder = OcspResponder::serve(listener, staple);
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&text).await;
    let body = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der], client_cert.key)),
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("OCSPLEAF"), "{body}");
    assert!(responder.hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_leaf_rejects_revoked_or_garbage_status() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPBAD").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_bad_ca");
    let ca_der = pem_first_der(&ca_path);

    let (listener, url) = bind_ocsp_listener();
    let revoked_client = issue_client_aia(&ca_params, &ca_key, Some(&url));
    let revoked = signed_ocsp_for(revoked_client.der.as_ref(), &ca_der, &ca_key, false);
    let responder = OcspResponder::serve(listener, revoked);
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&text).await;
    let revoked_get = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![revoked_client.der], revoked_client.key)),
        ),
        running.addrs[0],
    )
    .await;
    assert!(revoked_get.is_err(), "{revoked_get:?}");
    running.stop().await;
    drop(responder);

    let (listener, url) = bind_ocsp_listener();
    let garbage_client = issue_client_aia(&ca_params, &ca_key, Some(&url));
    let responder = OcspResponder::serve(listener, b"not-an-ocsp-response".to_vec());
    let running = Running::boot(&text).await;
    let garbage_get = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![garbage_client.der], garbage_client.key)),
        ),
        running.addrs[0],
    )
    .await;
    assert!(garbage_get.is_err(), "{garbage_get:?}");
    running.stop().await;
    drop(responder);
}

#[tokio::test]
async fn ssl_ocsp_leaf_rejects_client_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPAIA").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_aia_ca");
    let client_cert = issue_client_aia(&ca_params, &ca_key, None);
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&text).await;
    let missing = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der], client_cert.key)),
        ),
        running.addrs[0],
    )
    .await;
    assert!(missing.is_err(), "{missing:?}");
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_off_allows_client_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPOFF").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_off_ca");
    let client_cert = issue_client_aia(&ca_params, &ca_key, None);
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp off;",
        &public,
    );
    let running = Running::boot(&text).await;
    let body = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der], client_cert.key)),
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("OCSPOFF"), "{body}");
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_optional_without_client_cert_skips_ocsp() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPOPT").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (_ca_params, _ca_key, ca_path) = write_ca(dir.path(), "ocsp_opt_ca");
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client optional; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&text).await;
    let body = tls_get(
        client(trust(&server_der), &[&TLS12, &TLS13], &[b"http/1.1"], None),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("OCSPOPT"), "{body}");
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_on_queries_intermediate_and_leaf_does_not() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPCHAIN").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let mut root_params =
        rcgen::CertificateParams::new(vec!["ocsp-root.example".to_string()]).unwrap();
    root_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    root_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    root_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ocsp-root-ca");
    let root_key = rcgen::KeyPair::generate().unwrap();
    let root_cert = root_params.self_signed(&root_key).unwrap();
    let root_path = dir.path().join("ocsp_root_ca.pem");
    std::fs::write(&root_path, root_cert.pem()).unwrap();
    let root_der = pem_first_der(&root_path);

    let (leaf_listener, leaf_url) = bind_ocsp_listener();
    let (int_listener, int_url) = bind_ocsp_listener();

    let int_key = rcgen::KeyPair::generate().unwrap();
    let mut int_params =
        rcgen::CertificateParams::new(vec!["ocsp-int.example".to_string()]).unwrap();
    int_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    int_params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    int_params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ocsp-int-ca");
    int_params
        .custom_extensions
        .push(aia_ocsp_extension(&int_url));
    let root_issuer = rcgen::Issuer::from_params(&root_params, &root_key);
    let int_cert = int_params.signed_by(&int_key, &root_issuer).unwrap();
    let int_der = CertificateDer::from(int_cert.der().to_vec());

    let client_cert = issue_client_aia(&int_params, &int_key, Some(&leaf_url));
    let leaf_staple = signed_ocsp_for(client_cert.der.as_ref(), int_der.as_ref(), &int_key, true);
    let int_staple = signed_ocsp_for(int_der.as_ref(), &root_der, &root_key, true);
    let leaf_responder = OcspResponder::serve(leaf_listener, leaf_staple);
    let int_responder = OcspResponder::serve(int_listener, int_staple);

    let leaf_text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &root_path,
        "ssl_verify_client on; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&leaf_text).await;
    let leaf_body = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((
                vec![client_cert.der.clone(), int_der.clone()],
                client_cert.key.clone_key(),
            )),
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(leaf_body.contains("OCSPCHAIN"), "{leaf_body}");
    assert!(leaf_responder.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(int_responder.hits.load(Ordering::SeqCst), 0);
    running.stop().await;

    let on_text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &root_path,
        "ssl_verify_client on; ssl_ocsp on;",
        &public,
    );
    let running = Running::boot(&on_text).await;
    let on_body = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((
                vec![client_cert.der.clone(), int_der.clone()],
                client_cert.key.clone_key(),
            )),
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(on_body.contains("OCSPCHAIN"), "{on_body}");
    assert!(int_responder.hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;

    let mut bare_int =
        rcgen::CertificateParams::new(vec!["ocsp-int-bare.example".to_string()]).unwrap();
    bare_int.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    bare_int.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    bare_int
        .distinguished_name
        .push(rcgen::DnType::CommonName, "ocsp-int-bare");
    let bare_key = rcgen::KeyPair::generate().unwrap();
    let bare_cert = bare_int.signed_by(&bare_key, &root_issuer).unwrap();
    let bare_der = CertificateDer::from(bare_cert.der().to_vec());
    let (bare_listener, bare_url) = bind_ocsp_listener();
    let bare_client = issue_client_aia(&bare_int, &bare_key, Some(&bare_url));
    let bare_staple = signed_ocsp_for(bare_client.der.as_ref(), bare_der.as_ref(), &bare_key, true);
    let _bare_responder = OcspResponder::serve(bare_listener, bare_staple);
    let running = Running::boot(&on_text).await;
    let missing_int = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![bare_client.der, bare_der], bare_client.key)),
        ),
        running.addrs[0],
    )
    .await;
    assert!(missing_int.is_err(), "{missing_int:?}");
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_responder_accepts_client_without_aia() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPRESP").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_resp_ca");
    let ca_der = pem_first_der(&ca_path);
    let (listener, url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, None);
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    let responder = OcspResponder::serve(listener, staple);
    let extra = format!("ssl_verify_client on; ssl_ocsp leaf; ssl_ocsp_responder {url};");
    let text = ocsp_mtls_text(&server_cert, &server_key, &ca_path, &extra, &public);
    let running = Running::boot(&text).await;
    let body = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der], client_cert.key)),
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("OCSPRESP"), "{body}");
    assert!(responder.hits.load(Ordering::SeqCst) >= 1);
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_responder_rejects_garbage_status() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPRESPBAD").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_resp_bad_ca");
    let (listener, url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, None);
    let responder = OcspResponder::serve(listener, b"not-an-ocsp-response".to_vec());
    let extra = format!("ssl_verify_client on; ssl_ocsp leaf; ssl_ocsp_responder {url};");
    let text = ocsp_mtls_text(&server_cert, &server_key, &ca_path, &extra, &public);
    let running = Running::boot(&text).await;
    let garbage_get = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der], client_cert.key)),
        ),
        running.addrs[0],
    )
    .await;
    assert!(garbage_get.is_err(), "{garbage_get:?}");
    running.stop().await;
    drop(responder);
}

#[tokio::test]
async fn ssl_ocsp_responder_overrides_client_aia_url() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPOVER").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_over_ca");
    let ca_der = pem_first_der(&ca_path);
    let (aia_listener, aia_url) = bind_ocsp_listener();
    let (override_listener, override_url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&aia_url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    let aia_responder = OcspResponder::serve(aia_listener, b"not-an-ocsp-response".to_vec());
    let override_responder = OcspResponder::serve(override_listener, staple);
    let extra = format!("ssl_verify_client on; ssl_ocsp leaf; ssl_ocsp_responder {override_url};");
    let text = ocsp_mtls_text(&server_cert, &server_key, &ca_path, &extra, &public);
    let running = Running::boot(&text).await;
    let body = tls_get(
        client(
            trust(&server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der], client_cert.key)),
        ),
        running.addrs[0],
    )
    .await
    .unwrap();
    assert!(body.contains("OCSPOVER"), "{body}");
    assert!(override_responder.hits.load(Ordering::SeqCst) >= 1);
    assert_eq!(aia_responder.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
}

async fn ocsp_client_get(
    server_der: &CertificateDer<'static>,
    client_cert: &Issued,
    addr: SocketAddr,
) -> std::io::Result<String> {
    tls_get(
        client(
            trust(server_der),
            &[&TLS12, &TLS13],
            &[b"http/1.1"],
            Some((vec![client_cert.der.clone()], client_cert.key.clone_key())),
        ),
        addr,
    )
    .await
}

#[tokio::test]
async fn ssl_ocsp_cache_off_fetches_every_handshake() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPCACHEOFF").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_cache_off_ca");
    let ca_der = pem_first_der(&ca_path);
    let (listener, url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    let responder = OcspResponder::serve(listener, staple);
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&text).await;
    let first = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(first.contains("OCSPCACHEOFF"), "{first}");
    let second = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(second.contains("OCSPCACHEOFF"), "{second}");
    assert!(responder.hits.load(Ordering::SeqCst) >= 2);
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_cache_shared_skips_second_fetch() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPCACHEHIT").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_cache_hit_ca");
    let ca_der = pem_first_der(&ca_path);
    let (listener, url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    let responder = OcspResponder::serve(listener, staple);
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp leaf; ssl_ocsp_cache shared:OCSP:1m;",
        &public,
    );
    let running = Running::boot(&text).await;
    let first = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(first.contains("OCSPCACHEHIT"), "{first}");
    let after_first = responder.hits.load(Ordering::SeqCst);
    assert!(after_first >= 1);
    let second = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(second.contains("OCSPCACHEHIT"), "{second}");
    assert_eq!(responder.hits.load(Ordering::SeqCst), after_first);
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_cache_does_not_store_garbage_status() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPCACHEBAD").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_cache_bad_ca");
    let ca_der = pem_first_der(&ca_path);
    let (listener, url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&url));
    let responder = OcspResponder::serve(listener, b"not-an-ocsp-response".to_vec());
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client on; ssl_ocsp leaf; ssl_ocsp_cache shared:OCSPBAD:1m;",
        &public,
    );
    let running = Running::boot(&text).await;
    let garbage = ocsp_client_get(&server_der, &client_cert, running.addrs[0]).await;
    assert!(garbage.is_err(), "{garbage:?}");
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    responder.set_body(staple);
    let good = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(good.contains("OCSPCACHEBAD"), "{good}");
    running.stop().await;
}

#[tokio::test]
async fn ssl_ocsp_cache_shared_skips_override_responder() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPCACHEOVER").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_cache_over_ca");
    let ca_der = pem_first_der(&ca_path);
    let (aia_listener, aia_url) = bind_ocsp_listener();
    let (override_listener, override_url) = bind_ocsp_listener();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&aia_url));
    let staple = signed_ocsp_for(client_cert.der.as_ref(), &ca_der, &ca_key, true);
    let aia_responder = OcspResponder::serve(aia_listener, b"not-an-ocsp-response".to_vec());
    let override_responder = OcspResponder::serve(override_listener, staple);
    let extra = format!(
        "ssl_verify_client on; ssl_ocsp leaf; ssl_ocsp_responder {override_url}; ssl_ocsp_cache shared:OCSPOVER:1m;"
    );
    let text = ocsp_mtls_text(&server_cert, &server_key, &ca_path, &extra, &public);
    let running = Running::boot(&text).await;
    let first = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(first.contains("OCSPCACHEOVER"), "{first}");
    let after_first = override_responder.hits.load(Ordering::SeqCst);
    assert!(after_first >= 1);
    assert_eq!(aia_responder.hits.load(Ordering::SeqCst), 0);
    let second = ocsp_client_get(&server_der, &client_cert, running.addrs[0])
        .await
        .unwrap();
    assert!(second.contains("OCSPCACHEOVER"), "{second}");
    assert_eq!(override_responder.hits.load(Ordering::SeqCst), after_first);
    assert_eq!(aia_responder.hits.load(Ordering::SeqCst), 0);
    running.stop().await;
}

struct StalledOcspResponder {
    port: u16,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl StalledOcspResponder {
    fn spawn() -> Self {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_t = Arc::clone(&stop);
        let thread = std::thread::spawn(move || {
            let mut held = Vec::new();
            while !stop_t.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut buf = [0u8; 512];
                        let _ = std::io::Read::read(&mut stream, &mut buf);
                        held.push(stream);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
            drop(held);
        });
        Self {
            port,
            stop,
            thread: Some(thread),
        }
    }

    fn url(&self) -> String {
        format!("http://127.0.0.1:{}/ocsp", self.port)
    }
}

impl Drop for StalledOcspResponder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

#[tokio::test]
async fn ssl_ocsp_slow_responder_does_not_block_other_handshakes() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "OCSPSLOW").unwrap();
    let (server_cert, server_key, server_der) = write_localhost_pair(dir.path());
    let (ca_params, ca_key, ca_path) = write_ca(dir.path(), "ocsp_slow_ca");
    let responder = StalledOcspResponder::spawn();
    let client_cert = issue_client_aia(&ca_params, &ca_key, Some(&responder.url()));
    let text = ocsp_mtls_text(
        &server_cert,
        &server_key,
        &ca_path,
        "ssl_verify_client optional; ssl_ocsp leaf;",
        &public,
    );
    let running = Running::boot(&text).await;
    let addr = running.addrs[0];
    let started = Instant::now();
    let slow_config = client(
        trust(&server_der),
        &[&TLS12, &TLS13],
        &[b"http/1.1"],
        Some((vec![client_cert.der], client_cert.key)),
    );
    let slow = tokio::spawn(tls_get(slow_config, addr));
    tokio::time::sleep(Duration::from_millis(100)).await;
    let fast = timeout(
        Duration::from_secs(2),
        tls_get(
            client(trust(&server_der), &[&TLS12, &TLS13], &[b"http/1.1"], None),
            addr,
        ),
    )
    .await
    .expect("plain handshake blocked by slow OCSP responder")
    .unwrap();
    assert!(fast.contains("OCSPSLOW"), "{fast}");
    assert!(
        !slow.is_finished(),
        "slow OCSP lookup finished before fast handshake"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    drop(responder);
    let slow = timeout(Duration::from_secs(2), slow)
        .await
        .expect("slow lookup did not unblock after responder closed")
        .unwrap();
    assert!(slow.is_err(), "{slow:?}");
    running.stop().await;
}

#[tokio::test]
async fn reload_keeps_tls_session_when_certificate_and_session_policy_stay() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "SECURE").unwrap();
    let (cert_pem, key_pem, server_der) = localhost_material();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    let path = dir.path().join("nginx.conf");
    let text = format!(
        "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; root \"{}\"; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_protocols TLSv1.2; ssl_session_cache builtin:4; ssl_session_tickets off; add_header X-Gen one; }} }}",
        slash(&public),
        slash(&cert),
        slash(&key)
    );
    std::fs::write(&path, &text).unwrap();
    let config = load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addrs()[0];
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        serve_server.serve(token).await.unwrap();
    });

    let roots = trust(&server_der);
    let persistent = client(roots.clone(), &[&TLS12], &[b"http/1.1"], None);
    let (_, _, first) = connect_info(persistent.clone(), addr).await.unwrap();
    assert!(!first);

    let next = text.replace("X-Gen one", "X-Gen two");
    std::fs::write(&path, next).unwrap();
    server.reload_path(&path).await.unwrap();

    let (_, _, resumed) = connect_info(persistent, addr).await.unwrap();
    assert!(resumed, "reload сбросил TLS session cache");

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_drops_tls_session_when_certificate_changes() {
    let dir = tempfile::tempdir().unwrap();
    let public = dir.path().join("public");
    std::fs::create_dir(&public).unwrap();
    std::fs::write(public.join("index.html"), "SECURE").unwrap();
    let (cert_pem, key_pem, server_der) = localhost_material();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, &cert_pem).unwrap();
    std::fs::write(&key, &key_pem).unwrap();
    let path = dir.path().join("nginx.conf");
    let text = format!(
        "http {{ server {{ listen 127.0.0.1:0 ssl; server_name localhost; root \"{}\"; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_protocols TLSv1.2; ssl_session_cache builtin:4; ssl_session_tickets off; }} }}",
        slash(&public),
        slash(&cert),
        slash(&key)
    );
    std::fs::write(&path, &text).unwrap();
    let config = load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addr = server.local_addrs()[0];
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        serve_server.serve(token).await.unwrap();
    });

    let persistent = client(trust(&server_der), &[&TLS12], &[b"http/1.1"], None);
    let (_, _, first) = connect_info(persistent.clone(), addr).await.unwrap();
    assert!(!first);

    let (next_pem, next_key, next_der) = localhost_material();
    std::fs::write(&cert, next_pem).unwrap();
    std::fs::write(&key, next_key).unwrap();
    server.reload_path(&path).await.unwrap();

    let resumed_client = client(trust(&next_der), &[&TLS12], &[b"http/1.1"], None);
    // Старый клиентский кэш не должен возобновить сессию на новом сертификате.
    let old_try = connect_info(persistent, addr).await;
    assert!(old_try.is_err() || !old_try.unwrap().2);
    let (_, _, fresh) = connect_info(resumed_client, addr).await.unwrap();
    assert!(!fresh);

    shutdown.cancel();
    task.await.unwrap();
}

#[tokio::test]
async fn reload_keeps_mail_tls_session_when_server_has_two_listens() {
    let dir = tempfile::tempdir().unwrap();
    let (cert_pem, key_pem, server_der) = localhost_material();
    let cert = dir.path().join("cert.pem");
    let key = dir.path().join("key.pem");
    std::fs::write(&cert, cert_pem).unwrap();
    std::fs::write(&key, key_pem).unwrap();
    let path = dir.path().join("nginx.conf");
    let text = format!(
        "mail {{ auth_http http://127.0.0.1:9/auth; server {{ listen 127.0.0.1:0 ssl; listen 127.0.0.2:0 ssl; protocol smtp; server_name localhost; ssl_certificate \"{}\"; ssl_certificate_key \"{}\"; ssl_protocols TLSv1.2; ssl_session_cache builtin:4; ssl_session_tickets off; }} }}",
        slash(&cert),
        slash(&key)
    );
    std::fs::write(&path, &text).unwrap();
    let config = load(&path).unwrap();
    let server = Server::bind(config).await.unwrap();
    let addrs = server.local_addrs();
    assert_eq!(addrs.len(), 2, "{addrs:?}");
    let shutdown = CancellationToken::new();
    let serve_server = server.clone();
    let token = shutdown.clone();
    let task = tokio::spawn(async move {
        serve_server.serve(token).await.unwrap();
    });

    let persistent = client(trust(&server_der), &[&TLS12], &[], None);
    let (_, _, first) = connect_info(persistent.clone(), addrs[0]).await.unwrap();
    assert!(!first);

    server.reload_path(&path).await.unwrap();

    let (_, _, resumed) = connect_info(persistent, addrs[1]).await.unwrap();
    assert!(resumed, "reload сбросил mail TLS session cache");

    shutdown.cancel();
    task.await.unwrap();
}
