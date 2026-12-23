use super::*;

/// Собранный при загрузке конфигурации клиентский TLS-профиль для backend
/// почтового прокси (`proxy_ssl on`). `ClientConfig` общий для всех соединений
/// server'а, поэтому rustls in-memory session store переиспользуется между
/// ними. Имя проверки/SNI выбирается на каждое соединение: явный
/// `proxy_ssl_name` либо адрес backend из ответа `auth_http`.
#[derive(Clone)]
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

/// base64 (с паддингом) для DER, без переводов строк.
fn base64_der(der: &[u8]) -> Vec<u8> {
    const ALPHA: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(der.len().div_ceil(3) * 4);
    let (chunks, remainder) = der.as_chunks::<3>();
    for chunk in chunks {
        let packed = (u32::from(chunk[0]) << 16) | (u32::from(chunk[1]) << 8) | u32::from(chunk[2]);
        for shift in [18, 12, 6, 0] {
            out.push(ALPHA[((packed >> shift) & 0x3f) as usize]);
        }
    }
    match remainder {
        [first, second] => {
            let packed = (u32::from(*first) << 16) | (u32::from(*second) << 8);
            for shift in [18, 12, 6] {
                out.push(ALPHA[((packed >> shift) & 0x3f) as usize]);
            }
            out.push(b'=');
        }
        [first] => {
            let packed = u32::from(*first) << 16;
            out.push(ALPHA[((packed >> 18) & 0x3f) as usize]);
            out.push(ALPHA[((packed >> 12) & 0x3f) as usize]);
            out.extend_from_slice(b"==");
        }
        _ => {}
    }
    out
}

/// PEM одного сертификата в формате OpenSSL `PEM_write_bio_X509`: строки
/// base64 по 64 символа, переводы строк LF и завершающий LF. Именно эти
/// байты nginx (`ngx_ssl_get_raw_certificate`) отдаёт в `Auth-SSL-Cert`.
pub(super) fn certificate_pem(der: &[u8]) -> Vec<u8> {
    let encoded = base64_der(der);
    let mut out = Vec::with_capacity(encoded.len() + encoded.len() / 64 + 64);
    out.extend_from_slice(b"-----BEGIN CERTIFICATE-----\n");
    for line in encoded.chunks(64) {
        out.extend_from_slice(line);
        out.push(b'\n');
    }
    out.extend_from_slice(b"-----END CERTIFICATE-----\n");
    out
}

/// Листовой сертификат клиента текущего TLS-соединения в PEM. Захватывается
/// только когда `auth_http_pass_client_cert on` и проверка клиента вообще
/// включена (`ssl_verify_client on|optional`), как `c->ssl && sslcf->verify`
/// в nginx; иначе сертификат не удерживается вовсе.
fn client_certificate_pem<S>(
    tls: &tokio_rustls::server::TlsStream<S>,
    session: &Session,
) -> Option<Vec<u8>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    if !session.auth_http_pass_client_cert || !session.client_auth {
        return None;
    }
    let certificates = tls.get_ref().1.peer_certificates()?;
    certificates
        .first()
        .map(|certificate| certificate_pem(certificate.as_ref()))
}

async fn accept_tls<S>(
    socket: S,
    config: Option<Arc<ServerConfig>>,
    limit: Duration,
    shutdown: &CancellationToken,
    mut handshake: trace::Span,
) -> Result<tokio_rustls::server::TlsStream<S>, End>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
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
        peer: socket_peer,
        session,
        implicit_tls,
        proxy_protocol,
    } = incoming;
    let local_addr = socket.inet_local_addr();
    let mut peer = socket_peer;
    let mut proxy = None;
    let mut prefix = Vec::new();
    if proxy_protocol {
        // nginx читает входной PROXY protocol до TLS/приветствия. Таймаут —
        // mail `timeout` (session.command_timeout), не proxy_timeout.
        match crate::server::proxy_protocol::read_header(&mut socket, session.command_timeout).await
        {
            Ok((info, rest)) => {
                if let Some(source) = info.source {
                    // Доверие проверяется по исходному socket peer, а не по
                    // адресу из заголовка.
                    if session
                        .real_ip_from
                        .iter()
                        .any(|net| net.contains(socket_peer.ip()))
                    {
                        peer = source;
                    }
                }
                proxy = Some(info);
                prefix = rest;
            }
            Err(()) => {
                // Нет/битый/зависший заголовок: закрываем без приветствия и
                // без обращения к auth_http/backend.
                tracing::debug!(%socket_peer, "почта: PROXY заголовок не принят");
                return;
            }
        }
    }
    let mut span = trace::start_root("mail.session", 0);
    if span.is_recording() {
        span.set_bool("background", true);
        span.set_str("protocol", session.protocol.as_str());
        span.set_str("client.addr", peer.to_string());
    }
    let context = span.context();
    // Box: в debug-сборке состояние await-цепочки mail-сессии
    // (drive → in_context → talk/accept_tls) слишком велико для стека
    // рабочего потока; упаковка не меняет семантику (как в serve_h2/H1).
    let run = Box::pin(async move {
        // Хвост после PROXY-заголовка (начало ClientHello или команды)
        // возвращается потоку через Prefixed без потерь.
        let mut socket = Prefixed {
            prefix,
            pos: 0,
            inner: socket,
        };
        // Один MailClient на соединение: effective peer/local и нейтральный
        // salt/challenge (POP3 greeting, SMTP/IMAP CRAM-MD5, digest), который
        // должен пережить STARTTLS (talk вызывается повторно).
        let mut client_side = MailClient {
            peer,
            local_addr,
            salt: None,
        };
        trace::in_context(context, async {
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
                        let client_cert_pem = client_certificate_pem(&tls, &session);
                        match talk(
                            &mut tls,
                            true,
                            true,
                            &session,
                            &mut client_side,
                            &shutdown,
                            client_cert_pem,
                        )
                        .await
                        {
                            Talk::Stop(end) => end,
                            Talk::Upgrade => End::aborted("protocol"),
                        }
                    }
                    Err(end) => end,
                }
            } else {
                match talk(
                    &mut socket,
                    false,
                    true,
                    &session,
                    &mut client_side,
                    &shutdown,
                    None,
                )
                .await
                {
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
                                let client_cert_pem = client_certificate_pem(&tls, &session);
                                match talk(
                                    &mut tls,
                                    true,
                                    false,
                                    &session,
                                    &mut client_side,
                                    &shutdown,
                                    client_cert_pem,
                                )
                                .await
                                {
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
        .await
    });
    // Данные PROXY-заголовка живут в task-local на всё соединение: из них
    // auth_http добавляет Proxy-Protocol-* независимо от доверия realip.
    let (end, starttls, tls_used) = match proxy {
        Some(info) => crate::server::proxy_protocol::scope(info, run).await,
        None => run.await,
    };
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
