use super::*;

pub(super) const MAX_PEM: u64 = 1024 * 1024;

pub(crate) fn server_tls(
    cert_path: &Path,
    key_path: &Path,
    tls12: bool,
    tls13: bool,
) -> Result<Arc<ServerConfig>, String> {
    let versions: &[&rustls::SupportedProtocolVersion] = match (tls12, tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("ssl_protocols пуст".into()),
    };
    let certs = load_certs(cert_path)?;
    let key = load_key(key_path)?;
    let config = ServerConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(versions)
        .map_err(|_| "ssl_protocols не поддерживаются".to_string())?
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .map_err(|_| format!("ssl_certificate_key не принят: {}", key_path.display()))?;
    Ok(Arc::new(config))
}

pub(super) fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, String> {
    let bytes = read_pem(path, "ssl_certificate")?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| format!("ssl_certificate не разобран: {}", path.display()))?;
    if certs.is_empty() {
        return Err(format!("ssl_certificate пуст: {}", path.display()));
    }
    Ok(certs)
}

pub(super) fn load_key(path: &Path) -> Result<PrivateKeyDer<'static>, String> {
    let bytes = read_pem(path, "ssl_certificate_key")?;
    PrivateKeyDer::from_pem_slice(&bytes)
        .map_err(|_| format!("ssl_certificate_key не разобран: {}", path.display()))
}

pub(super) fn read_pem(path: &Path, name: &str) -> Result<Vec<u8>, String> {
    let meta =
        std::fs::metadata(path).map_err(|_| format!("{name}: нет файла {}", path.display()))?;
    if meta.len() > MAX_PEM {
        return Err(format!("{name}: файл больше 1 МиБ"));
    }
    std::fs::read(path).map_err(|_| format!("{name}: нет файла {}", path.display()))
}

pub async fn drive(incoming: Incoming, shutdown: CancellationToken, active: Arc<AtomicUsize>) {
    let _busy = Busy::enter(&active);
    let Incoming {
        mut socket,
        peer,
        session,
    } = incoming;
    let mut span = trace::start_root("mail.session", 0);
    if span.is_recording() {
        span.set_bool("background", true);
        span.set_str("protocol", session.protocol.as_str());
        span.set_str("client.addr", peer.to_string());
    }
    let context = span.context();
    let (end, starttls) = trace::in_context(context, async {
        tracing::debug!(%peer, protocol = session.protocol.as_str(), "почта");
        let mut starttls = false;
        let end = match talk(&mut socket, false, true, &session, peer, &shutdown).await {
            Talk::Upgrade => {
                let mut handshake = trace::start_child("tls.handshake", SpanKind::Server);
                if handshake.is_recording() {
                    handshake.set_bool("mtls", false);
                }
                let Some(config) = session.tls.clone() else {
                    if handshake.is_recording() {
                        handshake.record_error("tls");
                    }
                    handshake.finish_with("error");
                    return (End::error("tls"), false);
                };
                let acceptor = tokio_rustls::TlsAcceptor::from(config);
                let accepted = tokio::select! {
                    () = shutdown.cancelled() => {
                        if handshake.is_recording() {
                            handshake.set_str("error.kind", "cancel");
                        }
                        handshake.finish_with("aborted");
                        return (End::aborted("cancel"), false);
                    }
                    result = timeout(session.command_timeout, acceptor.accept(socket)) => result,
                };
                let mut tls = match accepted {
                    Ok(Ok(tls)) => tls,
                    Ok(Err(_)) => {
                        if handshake.is_recording() {
                            handshake.record_error("tls");
                        }
                        handshake.finish_with("error");
                        tracing::debug!(%peer, "starttls");
                        return (End::error("tls"), false);
                    }
                    Err(_) => {
                        if handshake.is_recording() {
                            handshake.record_error("timeout");
                        }
                        handshake.finish_with("error");
                        tracing::debug!(%peer, "starttls");
                        return (End::error("timeout"), false);
                    }
                };
                if handshake.is_recording() {
                    let connection = tls.get_ref().1;
                    handshake.set_str(
                        "version",
                        crate::tls::version_name(connection.protocol_version()),
                    );
                    handshake.set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
                }
                handshake.finish_with("complete");
                starttls = true;
                match talk(&mut tls, true, false, &session, peer, &shutdown).await {
                    Talk::Stop(end) => end,
                    Talk::Upgrade => End::aborted("protocol"),
                }
            }
            Talk::Stop(end) => end,
        };
        (end, starttls)
    })
    .await;
    if span.is_recording() {
        span.set_bool("starttls", starttls);
        span.set_bool("tls", starttls);
    }
    apply_end(&mut span, end);
    span.finish_with(end.outcome);
}

pub(super) fn tls_offer(session: &Session, secure: bool) -> bool {
    !secure && matches!(session.starttls, StartTls::On | StartTls::Only)
}

pub(super) fn clear_blocked(session: &Session, secure: bool) -> bool {
    !secure && session.starttls == StartTls::Only
}
