//! Транспорт gRPC-апстрима: TCP/TLS-подключение, HTTP/2 handshake, обёртки потока и клиентский TLS-профиль.

use super::*;

pub(super) struct TlsUp {
    pub(super) config: Arc<ClientConfig>,
    pub(super) server_name: bool,
    pub(super) name: Option<String>,
    pub(super) default_name: Option<String>,
}

impl Clone for TlsUp {
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            server_name: self.server_name,
            name: self.name.clone(),
            default_name: self.default_name.clone(),
        }
    }
}

pub(super) async fn connect(
    grpc: &Grpc,
    addr: SocketAddr,
    parent: Option<&TraceContext>,
) -> Result<hyper::client::conn::http2::SendRequest<ReqBody>, Fail> {
    let tcp = match timeout(grpc.connect_timeout, tcp_connect(grpc, addr)).await {
        Err(_) => return Err(Fail::Timeout),
        Ok(Err(_)) => return Err(Fail::Error),
        Ok(Ok(stream)) => stream,
    };
    let io = tls_wrap(grpc, addr, tcp, parent).await?;
    let (probe_tx, probe_rx) = tokio::sync::oneshot::channel();
    let watched = Watched {
        inner: io,
        probe: Mutex::new(Some(probe_tx)),
    };
    let mut builder = hyper::client::conn::http2::Builder::new(TokioExecutor::new());
    builder.timer(TokioTimer::new());
    let handshake = builder.handshake(TokioIo::new(watched));
    let (sender, connection) = match timeout(grpc.connect_timeout, handshake).await {
        Err(_) => return Err(Fail::Timeout),
        Ok(Err(_)) => return Err(Fail::Error),
        Ok(Ok(pair)) => pair,
    };
    tokio::spawn(async move {
        let _ = connection.await;
    });
    // Клиентский preface уже ушёл. Ждём байт сервера или обрыв, и только потом
    // отдаём тело: сброс до ответа HTTP/2 не считается отправленным запросом.
    match timeout(grpc.connect_timeout, probe_rx).await {
        Err(_) => Err(Fail::Timeout),
        Ok(Ok(true)) => Ok(sender),
        Ok(_) => Err(Fail::Error),
    }
}

/// Новое TCP-соединение gRPC через общий с HTTP-прокси `connect_upstream`:
/// `grpc_bind` (статический локальный адрес) и `grpc_socket_keepalive`
/// (SO_KEEPALIVE) применяются одинаково для plain и TLS-апстримов.
pub(super) async fn tcp_connect(grpc: &Grpc, addr: SocketAddr) -> io::Result<TcpStream> {
    let stream =
        crate::proxy::connect_upstream(addr, grpc.bind, grpc.socket_keepalive, false).await?;
    let _ = stream.set_nodelay(true);
    Ok(stream)
}

pub(super) async fn tls_wrap(
    grpc: &Grpc,
    addr: SocketAddr,
    tcp: TcpStream,
    parent: Option<&TraceContext>,
) -> Result<Io, Fail> {
    let Some(tls) = &grpc.tls else {
        return Ok(Io::Plain(tcp));
    };
    let mut handshake = phase_span_with_kind(parent, "tls.handshake", SpanKind::Client);
    if let Some(span) = handshake.as_mut() {
        span.set_str("network", "tcp");
        span.set_bool("tls", true);
        span.set_bool("server_name", tls.server_name);
        span.set_bool("mtls", false);
    }
    let name = match tls_name(tls, addr) {
        Ok(name) => name,
        Err(fail) => {
            finish_span(handshake.take(), TraceOutcome::Error("tls"));
            return Err(fail);
        }
    };
    let connector = TlsConnector::from(Arc::clone(&tls.config));
    match timeout(grpc.connect_timeout, connector.connect(name, tcp)).await {
        Err(_) => {
            finish_span(handshake.take(), TraceOutcome::Timeout("timeout"));
            Err(Fail::Timeout)
        }
        Ok(Err(err)) => {
            let kind = tls_handshake_error_kind(&err);
            let outcome = if kind == "timeout" {
                TraceOutcome::Timeout("timeout")
            } else {
                TraceOutcome::Error(kind)
            };
            finish_span(handshake.take(), outcome);
            Err(Fail::Error)
        }
        Ok(Ok(stream)) => {
            if let Some(span) = handshake.as_mut() {
                let connection = stream.get_ref().1;
                span.set_str(
                    "version",
                    crate::tls::version_name(connection.protocol_version()),
                );
                span.set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
            }
            finish_span(handshake.take(), TraceOutcome::Complete);
            Ok(Io::Tls(Box::new(stream)))
        }
    }
}

pub(super) fn tls_name_text(tls: &TlsUp, addr: SocketAddr) -> String {
    // `grpc_ssl_server_name` управляет только SNI (config.enable_sni);
    // проверяемое имя берётся из `grpc_ssl_name`, а без него — из хоста
    // `grpc_pass` (как в nginx), с fallback на адрес апстрима.
    tls.name
        .clone()
        .or_else(|| tls.default_name.clone())
        .unwrap_or_else(|| addr.ip().to_string())
}

pub(super) fn tls_name(tls: &TlsUp, addr: SocketAddr) -> Result<ServerName<'static>, Fail> {
    ServerName::try_from(tls_name_text(tls, addr)).map_err(|_| Fail::Error)
}

pub(super) enum Io {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

/// Первое чтение: true, если апстрим прислал байты, false при EOF или ошибке.
pub(super) struct Watched {
    inner: Io,
    probe: Mutex<Option<tokio::sync::oneshot::Sender<bool>>>,
}

impl Watched {
    fn report(&self, alive: bool) {
        let mut guard = self.probe.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(tx) = guard.take() {
            let _ = tx.send(alive);
        }
    }
}

impl AsyncRead for Watched {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                this.report(!buf.filled().is_empty());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => {
                this.report(false);
                Poll::Ready(Err(err))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl AsyncWrite for Watched {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

impl AsyncRead for Io {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_read(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Io {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_write(cx, buf),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_flush(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Self::Plain(stream) => Pin::new(stream).poll_shutdown(cx),
            Self::Tls(stream) => Pin::new(stream.as_mut()).poll_shutdown(cx),
        }
    }
}

pub(super) fn client_config(spec: &Spec, verify: bool) -> Result<ClientConfig, String> {
    crate::tls::build_client_config(&crate::tls::ClientTlsRequest {
        // Имя проверки для gRPC выбирается на каждый запрос (`grpc_ssl_name`),
        // поэтому общий конструктор конфигурации его не использует.
        name: String::new(),
        server_name: spec.server_name,
        verify,
        trusted: spec.trusted.clone(),
        tls12: spec.tls12,
        tls13: spec.tls13,
        client_cert: spec.client_cert.clone(),
        client_key: spec.client_key.clone(),
        session_reuse: spec.session_reuse.unwrap_or(true),
        ciphers: spec.ciphers.clone(),
        crl: spec.crl.clone(),
        http2: true,
        alpn: None,
        owner: crate::tls::TlsClientOwner::Grpc,
    })
}
