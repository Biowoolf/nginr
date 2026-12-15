// ---------- P0-06: HTTPS к обычному HTTP/1.1 upstream ----------

struct Pki {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
}

impl Pki {
    fn new() -> Self {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        Self { params, key }
    }

    fn pem(&self) -> String {
        self.params.self_signed(&self.key).unwrap().pem()
    }

    /// `client == false` — serverAuth сертификат, `true` — ClientAuth.
    fn issue(&self, names: &[&str], client: bool) -> (String, String) {
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(
            names
                .iter()
                .map(|name| name.to_string())
                .collect::<Vec<_>>(),
        )
        .unwrap();
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        params.extended_key_usages = vec![if client {
            rcgen::ExtendedKeyUsagePurpose::ClientAuth
        } else {
            rcgen::ExtendedKeyUsagePurpose::ServerAuth
        }];
        let issuer = rcgen::Issuer::from_params(&self.params, &self.key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        (cert.pem(), key.serialize_pem())
    }
}

fn conf_path(path: &std::path::Path) -> String {
    path.display().to_string().replace('\\', "/")
}

fn tls_server_config(
    cert_pem: &str,
    key_pem: &str,
    client_ca: Option<&str>,
    alpn: &[&str],
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    let certs: Vec<rustls::pki_types::CertificateDer<'static>> =
        rustls::pki_types::CertificateDer::pem_slice_iter(cert_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(key_pem.as_bytes()).unwrap();
    let provider = crate::tls::ring_provider();
    let builder = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(versions)
        .unwrap();
    let builder = match client_ca {
        Some(pem) => {
            let mut roots = rustls::RootCertStore::empty();
            for cert in rustls::pki_types::CertificateDer::pem_slice_iter(pem.as_bytes()) {
                roots.add(cert.unwrap()).unwrap();
            }
            let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
                Arc::new(roots),
                provider,
            )
            .build()
            .unwrap();
            builder.with_client_cert_verifier(verifier)
        }
        None => builder.with_no_client_auth(),
    };
    let mut config = builder.with_single_cert(certs, key).unwrap();
    config.alpn_protocols = alpn.iter().map(|item| item.as_bytes().to_vec()).collect();
    Arc::new(config)
}

#[derive(Clone, Debug)]
struct TlsSeen {
    sni: Option<String>,
    alpn: Option<String>,
    handshake: String,
    heads: Vec<String>,
}

struct TlsMock {
    addr: SocketAddr,
    seen: Arc<Mutex<Vec<TlsSeen>>>,
    accepts: Arc<AtomicU32>,
    shutdown: CancellationToken,
    task: tokio::task::JoinHandle<()>,
}

impl TlsMock {
    async fn start(config: Arc<rustls::ServerConfig>, keep: bool) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(config);
        let seen: Arc<Mutex<Vec<TlsSeen>>> = Arc::new(Mutex::new(Vec::new()));
        let accepts = Arc::new(AtomicU32::new(0));
        let shutdown = CancellationToken::new();
        let stop = shutdown.clone();
        let seen_loop = Arc::clone(&seen);
        let opened = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((socket, _)) = accepted else { break };
                opened.fetch_add(1, Ordering::SeqCst);
                let acceptor = acceptor.clone();
                let seen = Arc::clone(&seen_loop);
                tokio::spawn(async move {
                    let Ok(Ok(tls)) =
                        timeout(Duration::from_secs(5), acceptor.accept(socket)).await
                    else {
                        return;
                    };
                    let (sni, alpn, handshake) = {
                        let connection = tls.get_ref().1;
                        (
                            connection.server_name().map(str::to_string),
                            connection
                                .alpn_protocol()
                                .map(|item| String::from_utf8_lossy(item).into_owned()),
                            format!("{:?}", connection.handshake_kind()),
                        )
                    };
                    let idx = {
                        let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                        list.push(TlsSeen {
                            sni,
                            alpn,
                            handshake,
                            heads: Vec::new(),
                        });
                        list.len() - 1
                    };
                    let mut stream = tls;
                    loop {
                        let Some((head, _body)) = read_tls_message(&mut stream).await else {
                            break;
                        };
                        {
                            let mut list = seen.lock().unwrap_or_else(|err| err.into_inner());
                            list[idx].heads.push(head);
                        }
                        let response: &[u8] = if keep {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"
                        } else {
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok"
                        };
                        if stream.write_all(response).await.is_err() {
                            break;
                        }
                        if !keep {
                            break;
                        }
                    }
                });
            }
        });
        Self {
            addr,
            seen,
            accepts,
            shutdown,
            task,
        }
    }

    fn seen(&self) -> Vec<TlsSeen> {
        self.seen
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    async fn stop(self) {
        self.shutdown.cancel();
        let _ = self.task.await;
    }
}

async fn read_tls_message<S: tokio::io::AsyncRead + Unpin>(
    stream: &mut S,
) -> Option<(String, Vec<u8>)> {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 2048];
    let end = loop {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|part| part == b"\r\n\r\n") {
            break pos;
        }
        if buf.len() > 64 * 1024 {
            return None;
        }
    };
    let head = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut body = buf[end + 4..].to_vec();
    let need = head
        .lines()
        .find_map(|line| {
            let (name, value) = line.split_once(':')?;
            if name.eq_ignore_ascii_case("content-length") {
                value.trim().parse::<usize>().ok()
            } else {
                None
            }
        })
        .unwrap_or(0);
    while body.len() < need {
        let n = stream.read(&mut tmp).await.ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(need);
    Some((head, body))
}

#[tokio::test]
async fn https_upstream_with_trusted_ca_and_verify_on_is_200() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["h2", "http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /secure HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200") && body.ends_with("ok"), "{body}");
    let body = ask(
        running.addr,
        "POST /submit HTTP/1.1\r\nHost: t\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
    )
    .await;
    assert!(body.contains("200") && body.ends_with("ok"), "{body}");
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    for (index, item) in seen.iter().enumerate() {
        assert_eq!(
            item.alpn.as_deref(),
            Some("http/1.1"),
            "ALPN must be http/1.1 only: {seen:?}"
        );
        assert_eq!(item.sni, None, "SNI is off by default");
        assert_eq!(
            item.handshake,
            if index == 0 {
                "Some(Full)"
            } else {
                "Some(Resumed)"
            },
            "TLS session resumption is on by default"
        );
    }
    assert!(seen[0].heads[0].starts_with("GET /secure"), "{seen:?}");
    let second = seen[1].heads[0].to_ascii_lowercase();
    assert!(second.starts_with("post /submit"), "{second}");
    assert!(second.contains("content-length: 5"), "{second}");
    assert!(
        second.contains(&format!("host: 127.0.0.1:{}", mock.addr.port())),
        "{second}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_without_trusted_ca_is_502() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost", "127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let running = Running::boot(&conf(
        "",
        &format!("proxy_pass https://127.0.0.1:{};", mock.addr.port()),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("502"), "{body}");
    let seen = mock.seen();
    assert!(
        seen.iter().all(|item| item.heads.is_empty()),
        "untrusted upstream must not receive HTTP: {seen:?}"
    );
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_verify_off_is_200_and_warns() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let (running, _proxy, loaded) = Running::boot_watched(&conf(
        "",
        &format!(
            "proxy_ssl_verify off;\nproxy_pass https://127.0.0.1:{};",
            mock.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200") && body.ends_with("ok"), "{body}");
    assert!(
        loaded
            .warnings
            .iter()
            .any(|warning| warning.contains("proxy_ssl_verify off")),
        "{:?}",
        loaded.warnings
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni, None);
    assert_eq!(seen[0].alpn.as_deref(), Some("http/1.1"));
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_sni_name_and_host_are_independent() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    // Сертификат только для localhost: подключение по 127.0.0.1 проверяет
    // именно proxy_ssl_name, а не адрес и не Host.
    let (cert, key) = pki.issue(&["localhost"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let base = format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name localhost;\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        );

    let running = Running::boot(&conf(
        "",
        &format!("proxy_ssl_server_name on;\nproxy_set_header Host example.test;\n{base}"),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET /sni-on HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "SNI on: {body}");
    running.stop().await;

    let running = Running::boot(&conf("", &format!("proxy_ssl_server_name off;\n{base}"))).await;
    let body = ask(
        running.addr,
        "GET /sni-off HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "SNI off still verifies name: {body}");
    running.stop().await;

    for flag in ["on", "off"] {
        let running = Running::boot(&conf(
                "",
                &format!(
                    "proxy_ssl_server_name {flag};\nproxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_name wrong.test;\nproxy_pass https://127.0.0.1:{};",
                    conf_path(&ca_path),
                    mock.addr.port()
                ),
            ))
            .await;
        let body = ask(
            running.addr,
            "GET /mismatch HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("502"), "name mismatch, SNI {flag}: {body}");
        running.stop().await;
    }

    let seen = mock.seen();
    let successful: Vec<_> = seen
        .iter()
        .filter(|item| !item.heads.is_empty())
        .cloned()
        .collect();
    assert_eq!(successful.len(), 2, "{seen:?}");
    assert_eq!(successful[0].sni.as_deref(), Some("localhost"));
    let first_head = successful[0].heads[0].to_ascii_lowercase();
    assert!(first_head.contains("host: example.test"), "{first_head}");
    assert!(!first_head.contains("host: localhost"), "{first_head}");
    assert_eq!(successful[1].sni, None, "SNI off sends no server_name");
    let second_head = successful[1].heads[0].to_ascii_lowercase();
    assert!(
        second_head.contains(&format!("host: 127.0.0.1:{}", mock.addr.port())),
        "{second_head}"
    );
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_group_default_tls_name_is_group_name() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["backend"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
            &format!("upstream backend {{ server 127.0.0.1:{}; }}", mock.addr.port()),
            &format!(
                "proxy_ssl_server_name on;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://backend;",
                conf_path(&ca_path)
            ),
        ))
        .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    let seen = mock.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni.as_deref(), Some("backend"));
    let head = seen[0].heads[0].to_ascii_lowercase();
    assert!(head.contains("host: backend"), "{head}");
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_mtls_requires_and_presents_client_certificate() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (server_cert, server_key) = pki.issue(&["127.0.0.1"], false);
    let (client_cert, client_key) = pki.issue(&["client.test"], true);
    let ca_pem = pki.pem();
    let config = tls_server_config(
        &server_cert,
        &server_key,
        Some(&ca_pem),
        &["http/1.1"],
        &[&TLS12, &TLS13],
    );
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    std::fs::write(&ca_path, ca_pem).unwrap();
    std::fs::write(&cert_path, client_cert).unwrap();
    std::fs::write(&key_path, client_key).unwrap();

    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
            conf_path(&ca_path),
            mock.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("502"), "mTLS without client cert: {body}");
    running.stop().await;

    let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_trusted_certificate \"{}\";\nproxy_ssl_certificate \"{}\";\nproxy_ssl_certificate_key \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                conf_path(&cert_path),
                conf_path(&key_path),
                mock.addr.port()
            ),
        ))
        .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("200") && body.ends_with("ok"),
        "mTLS with pair: {body}"
    );
    running.stop().await;

    let bad = dir.path().join("bad.conf");
    let load = |text: &str| -> String {
        let path = dir.path().join("bad.conf");
        std::fs::write(&path, text).unwrap();
        crate::config::load(&path).unwrap_err().to_string()
    };
    let _ = bad;
    let only_cert = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; }} }} }}",
            conf_path(&cert_path)
        ));
    assert!(
        only_cert.contains("proxy_ssl_certificate_key"),
        "{only_cert}"
    );
    let only_key = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&key_path)
        ));
    assert!(only_key.contains("proxy_ssl_certificate_key"), "{only_key}");
    let stranger_key = dir.path().join("stranger.key");
    std::fs::write(
        &stranger_key,
        rcgen::KeyPair::generate().unwrap().serialize_pem(),
    )
    .unwrap();
    let mismatch = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&cert_path),
            conf_path(&stranger_key)
        ));
    assert!(mismatch.contains("proxy_ssl_certificate"), "{mismatch}");
    let bogus_key = dir.path().join("bogus.key");
    std::fs::write(&bogus_key, "not a private key").unwrap();
    let bogus = load(&format!(
            "events {{}} http {{ server {{ listen 127.0.0.1:9; location / {{ proxy_pass https://127.0.0.1:1; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; }} }} }}",
            conf_path(&cert_path),
            conf_path(&bogus_key)
        ));
    assert!(bogus.contains("proxy_ssl_certificate_key"), "{bogus}");
    mock.stop().await;
}

#[tokio::test]
async fn https_upstream_protocols_and_alpn_policy_are_enforced() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["127.0.0.1"], false);
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let trusted = format!("proxy_ssl_trusted_certificate \"{}\";", conf_path(&ca_path));

    let only12 = TlsMock::start(
        tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12]),
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_protocols TLSv1.3;\n{trusted}\nproxy_pass https://127.0.0.1:{};",
            only12.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("502"),
        "TLS1.3-only client vs TLS1.2 server: {body}"
    );
    running.stop().await;

    let running = Running::boot(&conf(
        "",
        &format!(
            "proxy_ssl_protocols TLSv1.2;\n{trusted}\nproxy_pass https://127.0.0.1:{};",
            only12.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("200"),
        "TLS1.2 allowed by proxy_ssl_protocols: {body}"
    );
    running.stop().await;
    only12.stop().await;

    // Сервер согласен только на h2 → клиент с ALPN http/1.1 не договаривается.
    let h2_only = TlsMock::start(
        tls_server_config(&cert, &key, None, &["h2"], &[&TLS12, &TLS13]),
        false,
    )
    .await;
    let running = Running::boot(&conf(
        "",
        &format!(
            "{trusted}\nproxy_pass https://127.0.0.1:{};",
            h2_only.addr.port()
        ),
    ))
    .await;
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(
        body.contains("502"),
        "h2-only upstream must fail ALPN: {body}"
    );
    running.stop().await;
    h2_only.stop().await;
}

#[tokio::test]
async fn https_upstream_handshake_timeout_is_504() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let stalled = listener.local_addr().unwrap();
    let hold = tokio::spawn(async move {
        if let Ok((socket, _)) = listener.accept().await {
            sleep(Duration::from_secs(10)).await;
            drop(socket);
        }
    });
    let running = Running::boot(&conf_timeouts(
        "1s",
        "2s",
        "2s",
        &format!("proxy_pass https://127.0.0.1:{};", stalled.port()),
    ))
    .await;
    let started = Instant::now();
    let body = ask(
        running.addr,
        "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("504"), "{body}");
    let elapsed = started.elapsed();
    assert!(elapsed >= Duration::from_millis(900), "{elapsed:?}");
    assert!(elapsed < Duration::from_secs(4), "{elapsed:?}");
    running.stop().await;
    hold.abort();
}

#[tokio::test]
async fn https_keepalive_pool_reuses_one_profile_and_isolates_other_profile() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["a.test", "b.test"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, true).await;
    let text = format!(
            "events {{ worker_connections 64; }}\nhttp {{\nproxy_connect_timeout 2s;\nproxy_read_timeout 2s;\nproxy_send_timeout 2s;\nupstream backend {{ server 127.0.0.1:{}; keepalive 2; }}\nserver {{\nlisten 127.0.0.1:0;\nlocation /a {{\nproxy_http_version 1.1;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;\nproxy_ssl_name a.test;\nproxy_pass https://backend;\n}}\nlocation /b {{\nproxy_http_version 1.1;\nproxy_ssl_verify off;\nproxy_ssl_server_name on;\nproxy_ssl_name b.test;\nproxy_pass https://backend;\n}}\n}}\n}}\n",
            mock.addr.port()
        );
    let running = Running::boot(&text).await;
    for _ in 0..2 {
        let body = ask(
            running.addr,
            "GET /a HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
    }
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        1,
        "same TLS profile must reuse the HTTP/1.1 keepalive connection"
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].sni.as_deref(), Some("a.test"));
    assert_eq!(seen[0].heads.len(), 2, "{seen:?}");
    assert!(seen[0].heads.iter().all(|head| head.starts_with("GET /a")));

    let body = ask(
        running.addr,
        "GET /b HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert!(body.contains("200"), "{body}");
    assert_eq!(
        mock.accepts.load(Ordering::SeqCst),
        2,
        "different TLS profile must not reuse the pooled connection"
    );
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[1].sni.as_deref(), Some("b.test"));
    assert_eq!(seen[1].heads.len(), 1, "{seen:?}");
    assert!(seen[1].heads[0].starts_with("GET /b"));
    for item in &seen {
        assert_eq!(item.alpn.as_deref(), Some("http/1.1"));
        let head = item.heads[0].to_ascii_lowercase();
        assert!(head.contains("host: backend"), "group name as Host: {head}");
    }
    running.stop().await;
    mock.stop().await;
}

#[tokio::test]
async fn https_pool_key_separates_scheme_verify_name_and_mtls_profiles() {
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["localhost"], false);
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("client.pem");
    let key_path = dir.path().join("client.key");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    std::fs::write(&cert_path, cert).unwrap();
    std::fs::write(&key_path, key).unwrap();
    let ca = conf_path(&ca_path);
    let text = format!(
            "events {{}} http {{ upstream backend {{ server 127.0.0.1:8443; }} server {{ listen 127.0.0.1:9; \
             location /plain {{ proxy_pass http://backend; }} \
             location /on {{ proxy_pass https://backend; }} \
             location /off {{ proxy_ssl_verify off; proxy_pass https://backend; }} \
             location /name {{ proxy_ssl_name other.test; proxy_pass https://backend; }} \
             location /mtls {{ proxy_ssl_trusted_certificate \"{ca}\"; proxy_ssl_certificate \"{}\"; proxy_ssl_certificate_key \"{}\"; proxy_pass https://backend; }} \
             location /trusted {{ proxy_ssl_trusted_certificate \"{ca}\"; proxy_pass https://backend; }} \
            }} }}",
            conf_path(&cert_path),
            conf_path(&key_path)
        );
    let conf_path_file = dir.path().join("nginx.conf");
    std::fs::write(&conf_path_file, text).unwrap();
    let config = crate::config::load(&conf_path_file).unwrap();
    let addr: SocketAddr = "127.0.0.1:8443".parse().unwrap();
    let keys: Vec<_> = config.sites[0]
        .locations
        .iter()
        .map(|location| location.proxy.as_ref().unwrap().pool_key(addr))
        .collect();
    assert_eq!(keys.len(), 6);
    assert!(!keys[0].secure && keys[0].profile_id == 0);
    for (left, right, what) in [
        (0usize, 1usize, "plain http != https"),
        (1, 2, "verify on != verify off"),
        (1, 3, "different effective TLS name"),
        (1, 4, "no mTLS != mTLS profile"),
        (1, 5, "webpki roots != custom trusted CA"),
    ] {
        assert_ne!(keys[left], keys[right], "{what}");
    }
    assert!(keys[1].secure && keys[1].verify && !keys[1].mtls);
    assert_eq!(keys[1].server_name, "backend");
    assert!(!keys[2].verify);
    assert_eq!(keys[3].server_name, "other.test");
    assert!(keys[4].mtls && keys[4].verify);
    for left in 0..keys.len() {
        for right in left + 1..keys.len() {
            assert_ne!(keys[left], keys[right], "keys {left} and {right}");
        }
    }
}

#[tokio::test]
async fn https_upstream_session_reuse_off_disables_tls_resumption() {
    use rustls::version::{TLS12, TLS13};
    let pki = Pki::new();
    let (cert, key) = pki.issue(&["127.0.0.1"], false);
    let config = tls_server_config(&cert, &key, None, &["http/1.1"], &[&TLS12, &TLS13]);
    let mock = TlsMock::start(config, false).await;
    let dir = tempfile::tempdir().unwrap();
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, pki.pem()).unwrap();
    let running = Running::boot(&conf(
            "",
            &format!(
                "proxy_ssl_session_reuse off;\nproxy_ssl_trusted_certificate \"{}\";\nproxy_pass https://127.0.0.1:{};",
                conf_path(&ca_path),
                mock.addr.port()
            ),
        ))
        .await;
    for _ in 0..2 {
        let body = ask(
            running.addr,
            "GET / HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n",
        )
        .await;
        assert!(body.contains("200"), "{body}");
    }
    let seen = mock.seen();
    assert_eq!(seen.len(), 2, "{seen:?}");
    assert_eq!(seen[0].handshake, "Some(Full)");
    assert_eq!(
        seen[1].handshake, "Some(Full)",
        "proxy_ssl_session_reuse off must disable TLS resumption: {seen:?}"
    );
    running.stop().await;
    mock.stop().await;
}
