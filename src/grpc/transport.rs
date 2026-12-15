//! Транспорт gRPC-апстрима: TCP/TLS-подключение, HTTP/2 handshake, обёртки потока и клиентский TLS-профиль.

use super::*;

pub(super) struct TlsUp {
    pub(super) config: Arc<ClientConfig>,
    pub(super) server_name: bool,
    pub(super) name: Option<String>,
}

impl Clone for TlsUp {
    fn clone(&self) -> Self {
        Self {
            config: Arc::clone(&self.config),
            server_name: self.server_name,
            name: self.name.clone(),
        }
    }
}

pub(super) async fn connect(
    grpc: &Grpc,
    addr: SocketAddr,
    parent: Option<&TraceContext>,
) -> Result<hyper::client::conn::http2::SendRequest<ReqBody>, Fail> {
    let tcp = match timeout(grpc.connect_timeout, TcpStream::connect(addr)).await {
        Err(_) => return Err(Fail::Timeout),
        Ok(Err(_)) => return Err(Fail::Error),
        Ok(Ok(stream)) => stream,
    };
    let _ = tcp.set_nodelay(true);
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

pub(super) fn tls_name(tls: &TlsUp, addr: SocketAddr) -> Result<ServerName<'static>, Fail> {
    let text = if let Some(name) = &tls.name {
        if tls.server_name || !name.is_empty() {
            name.clone()
        } else {
            addr.ip().to_string()
        }
    } else {
        addr.ip().to_string()
    };
    ServerName::try_from(text).map_err(|_| Fail::Error)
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

pub(super) fn load_roots(path: &Path) -> Result<RootCertStore, String> {
    let meta = std::fs::metadata(path)
        .map_err(|_| format!("grpc_ssl_trusted_certificate: нет файла {}", path.display()))?;
    if meta.len() > 1024 * 1024 {
        return Err("grpc_ssl_trusted_certificate: файл больше 1 МиБ".into());
    }
    let bytes = std::fs::read(path)
        .map_err(|_| format!("grpc_ssl_trusted_certificate: нет файла {}", path.display()))?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            format!(
                "grpc_ssl_trusted_certificate не разобран: {}",
                path.display()
            )
        })?;
    if certs.is_empty() {
        return Err(format!(
            "grpc_ssl_trusted_certificate пуст: {}",
            path.display()
        ));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots
            .add(cert)
            .map_err(|_| format!("grpc_ssl_trusted_certificate не принят: {}", path.display()))?;
    }
    Ok(roots)
}

pub(super) fn client_config(
    roots: RootCertStore,
    tls12: bool,
    tls13: bool,
) -> Result<ClientConfig, String> {
    let versions: &[&rustls::SupportedProtocolVersion] = match (tls12, tls13) {
        (true, true) => &[&TLS12, &TLS13],
        (true, false) => &[&TLS12],
        (false, true) => &[&TLS13],
        (false, false) => return Err("grpc_ssl_protocols пуст".into()),
    };
    let mut config = ClientConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(versions)
        .map_err(|_| "grpc_ssl_protocols не поддерживаются".to_string())?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"h2".to_vec()];
    Ok(config)
}
