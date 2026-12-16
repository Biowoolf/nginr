use super::*;

/// Собранный при загрузке конфигурации клиентский TLS-профиль для backend
/// почтового прокси (`proxy_ssl on`). `ClientConfig` общий для всех соединений
/// server'а, поэтому rustls in-memory session store переиспользуется между
/// ними. Имя проверки/SNI выбирается на каждое соединение: явный
/// `proxy_ssl_name` либо адрес backend из ответа `auth_http`.
pub struct MailProxyTls {
    pub(crate) config: Arc<rustls::client::ClientConfig>,
    pub(crate) name: Option<String>,
    pub(crate) verify: bool,
    pub(crate) mtls: bool,
}

impl MailProxyTls {
    fn server_name(&self, backend: SocketAddr) -> rustls::pki_types::ServerName<'static> {
        match &self.name {
            Some(name) => rustls::pki_types::ServerName::try_from(name.clone())
                .expect("proxy_ssl_name проверен при разборе конфигурации"),
            // В mail нет статического proxy_pass: адрес backend приходит из
            // Auth-Server/Auth-Port. Это аналог $proxy_host для проверки
            // сертификата, когда proxy_ssl_name не задан.
            None => rustls::pki_types::ServerName::from(backend.ip()),
        }
    }
}

async fn accept_tls(
    socket: TcpStream,
    config: Option<Arc<ServerConfig>>,
    limit: Duration,
    shutdown: &CancellationToken,
    mut handshake: trace::Span,
) -> Result<tokio_rustls::server::TlsStream<TcpStream>, End> {
    let Some(config) = config else {
        if handshake.is_recording() {
            handshake.record_error("tls");
        }
        handshake.finish_with("error");
        return Err(End::error("tls"));
    };
    let acceptor = tokio_rustls::TlsAcceptor::from(config);
    let accepted = tokio::select! {
        () = shutdown.cancelled() => {
            if handshake.is_recording() {
                handshake.set_str("error.kind", "cancel");
            }
            handshake.finish_with("aborted");
            return Err(End::aborted("cancel"));
        }
        result = timeout(limit, acceptor.accept(socket)) => result,
    };
    let tls = match accepted {
        Ok(Ok(tls)) => tls,
        Ok(Err(_)) => {
            if handshake.is_recording() {
                handshake.record_error("tls");
            }
            handshake.finish_with("error");
            return Err(End::error("tls"));
        }
        Err(_) => {
            if handshake.is_recording() {
                handshake.record_error("timeout");
            }
            handshake.finish_with("error");
            return Err(End::error("timeout"));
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
    Ok(tls)
}

/// Клиентское рукопожатие к почтовому backend. Вызывается только после
/// успешного auth_http и TCP connect, до записи клиентского prelude: при
/// ошибке ни один байт протокола/пароля не попадает в сокет открытым текстом.
pub(super) async fn connect_backend_tls(
    socket: TcpStream,
    tls: &MailProxyTls,
    backend: SocketAddr,
    limit: Duration,
    shutdown: &CancellationToken,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, End> {
    let mut handshake = trace::start_child("mail.backend_tls", SpanKind::Client);
    if handshake.is_recording() {
        handshake.set_bool("verify", tls.verify);
        handshake.set_bool("sni", tls.config.enable_sni);
        handshake.set_bool("mtls", tls.mtls);
    }
    let connector = tokio_rustls::TlsConnector::from(Arc::clone(&tls.config));
    let connected = tokio::select! {
        () = shutdown.cancelled() => {
            if handshake.is_recording() {
                handshake.set_str("error.kind", "cancel");
            }
            handshake.finish_with("aborted");
            return Err(End::aborted("cancel"));
        }
        result = timeout(limit, connector.connect(tls.server_name(backend), socket)) => result,
    };
    match connected {
        Ok(Ok(stream)) => {
            if handshake.is_recording() {
                let connection = stream.get_ref().1;
                handshake.set_str(
                    "version",
                    crate::tls::version_name(connection.protocol_version()),
                );
                handshake.set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
            }
            handshake.finish_with("complete");
            Ok(stream)
        }
        Ok(Err(_)) => {
            if handshake.is_recording() {
                handshake.record_error("tls");
            }
            handshake.finish_with("error");
            Err(End::error("tls"))
        }
        Err(_) => {
            if handshake.is_recording() {
                handshake.record_error("timeout");
            }
            handshake.finish_with("error");
            Err(End::error("timeout"))
        }
    }
}

pub async fn drive(incoming: Incoming, shutdown: CancellationToken, active: Arc<AtomicUsize>) {
    let _busy = Busy::enter(&active);
    let Incoming {
        mut socket,
        peer,
        session,
        implicit_tls,
    } = incoming;
    let mut span = trace::start_root("mail.session", 0);
    if span.is_recording() {
        span.set_bool("background", true);
        span.set_str("protocol", session.protocol.as_str());
        span.set_str("client.addr", peer.to_string());
    }
    let context = span.context();
    let (end, starttls, tls_used) = trace::in_context(context, async {
        tracing::debug!(%peer, protocol = session.protocol.as_str(), "почта");
        let mut starttls = false;
        let mut tls_used = false;
        let end = if implicit_tls {
            let mut handshake = trace::start_child("tls.handshake", SpanKind::Server);
            if handshake.is_recording() {
                handshake.set_bool("mtls", session.client_auth);
            }
            match accept_tls(
                socket,
                session.tls.clone(),
                session.command_timeout,
                &shutdown,
                handshake,
            )
            .await
            {
                Ok(mut tls) => {
                    tls_used = true;
                    match talk(&mut tls, true, true, &session, peer, &shutdown).await {
                        Talk::Stop(end) => end,
                        Talk::Upgrade => End::aborted("protocol"),
                    }
                }
                Err(end) => end,
            }
        } else {
            match talk(&mut socket, false, true, &session, peer, &shutdown).await {
                Talk::Upgrade => {
                    let mut handshake = trace::start_child("tls.handshake", SpanKind::Server);
                    if handshake.is_recording() {
                        handshake.set_bool("mtls", session.client_auth);
                    }
                    match accept_tls(
                        socket,
                        session.tls.clone(),
                        session.command_timeout,
                        &shutdown,
                        handshake,
                    )
                    .await
                    {
                        Ok(mut tls) => {
                            starttls = true;
                            tls_used = true;
                            match talk(&mut tls, true, false, &session, peer, &shutdown).await {
                                Talk::Stop(end) => end,
                                Talk::Upgrade => End::aborted("protocol"),
                            }
                        }
                        Err(end) => end,
                    }
                }
                Talk::Stop(end) => end,
            }
        };
        (end, starttls, tls_used)
    })
    .await;
    if span.is_recording() {
        span.set_bool("starttls", starttls);
        span.set_bool("tls", tls_used);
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
