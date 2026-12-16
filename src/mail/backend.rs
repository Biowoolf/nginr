use super::*;

/// Исходящий PROXY v1 для backend: адреса и порты клиентского соединения
/// (effective peer после M1 и локальный listener), не адреса backend-сокета.
/// v2 здесь не пишется; при несовпадении семейств или отсутствии local —
/// `PROXY UNKNOWN`.
pub(super) fn mail_proxy_v1_header(peer: SocketAddr, local: Option<SocketAddr>) -> Vec<u8> {
    match (peer.ip(), local) {
        (IpAddr::V4(source), Some(local)) if local.is_ipv4() => format!(
            "PROXY TCP4 {source} {} {} {}\r\n",
            local.ip(),
            peer.port(),
            local.port()
        )
        .into_bytes(),
        (IpAddr::V6(source), Some(local)) if local.is_ipv6() => format!(
            "PROXY TCP6 {source} {} {} {}\r\n",
            local.ip(),
            peer.port(),
            local.port()
        )
        .into_bytes(),
        _ => b"PROXY UNKNOWN\r\n".to_vec(),
    }
}

pub(super) struct TunnelReport {
    end: End,
    bytes_tx: u64,
    bytes_rx: u64,
}

pub(super) enum ConnectAttempt {
    Cancelled,
    Timeout,
    Failed,
    Connected(TcpStream),
}

/// Счётчик байтов обоих направлений туннеля. Создаётся только при
/// записываемом span; при выключенной трассировке используется старый путь.
pub(super) struct Counted<T> {
    inner: T,
    read: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = std::pin::Pin::new(&mut this.inner).poll_read(cx, buf);
        if let std::task::Poll::Ready(Ok(())) = &poll {
            let added = buf.filled().len().saturating_sub(before);
            if added > 0 {
                this.read.fetch_add(added as u64, Ordering::Relaxed);
            }
        }
        poll
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Counted<T> {
    fn poll_write(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = std::pin::Pin::new(&mut this.inner).poll_write(cx, buf);
        if let std::task::Poll::Ready(Ok(added)) = &poll {
            if *added > 0 {
                this.written.fetch_add(*added as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(super) async fn login<S>(
    io: &mut S,
    session: &Session,
    peer: SocketAddr,
    shutdown: &CancellationToken,
    attempt: Attempt,
    reject: &str,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut auth_span = trace::start_child("mail.auth_backend", SpanKind::Client);
    let auth = auth_exchange(session, peer, &attempt, shutdown).await;
    if auth_span.is_recording() {
        if let Some(status) = auth.status {
            auth_span.set_i64("http.response.status_code", i64::from(status));
        }
    }
    let Some(backend) = auth.backend else {
        let kind = auth.error_kind.unwrap_or("auth");
        if auth_span.is_recording() {
            if kind == "cancel" {
                auth_span.set_str("error.kind", kind);
            } else {
                auth_span.record_error(kind);
            }
        }
        if kind == "cancel" {
            auth_span.finish_with("aborted");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::aborted("cancel"));
        }
        auth_span.finish_with("error");
        let _ = send(io, reject, session.command_timeout).await;
        return Action::Stop(End::error(kind));
    };
    auth_span.finish_with("complete");
    let mut connect_span = trace::start_child("mail.backend_connect", SpanKind::Client);
    let connected = tokio::select! {
        () = shutdown.cancelled() => ConnectAttempt::Cancelled,
        result = timeout(session.command_timeout, TcpStream::connect(backend)) => match result {
            Err(_) => ConnectAttempt::Timeout,
            Ok(Err(_)) => ConnectAttempt::Failed,
            Ok(Ok(stream)) => ConnectAttempt::Connected(stream),
        },
    };
    let mut upstream = match connected {
        ConnectAttempt::Connected(stream) => {
            connect_span.finish_with("complete");
            stream
        }
        ConnectAttempt::Cancelled => {
            if connect_span.is_recording() {
                connect_span.set_str("error.kind", "cancel");
            }
            connect_span.finish_with("aborted");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::aborted("cancel"));
        }
        ConnectAttempt::Timeout => {
            if connect_span.is_recording() {
                connect_span.record_error("timeout");
            }
            connect_span.finish_with("error");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::error("timeout"));
        }
        ConnectAttempt::Failed => {
            if connect_span.is_recording() {
                connect_span.record_error("connect");
            }
            connect_span.finish_with("error");
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::error("connect"));
        }
    };
    crate::http::disable_nagle(&upstream);
    match &session.proxy_tls {
        Some(tls) => {
            match connect_backend_tls(upstream, tls, backend, session.command_timeout, shutdown)
                .await
            {
                Ok(mut tls) => {
                    authenticated_tunnel(io, &mut tls, &attempt, peer, session, shutdown, reject)
                        .await
                }
                Err(end) => {
                    let _ = send(io, reject, session.command_timeout).await;
                    Action::Stop(end)
                }
            }
        }
        None => {
            authenticated_tunnel(io, &mut upstream, &attempt, peer, session, shutdown, reject).await
        }
    }
}

/// После успешного auth_http (и TLS-рукопожатия, если включён proxy_ssl)
/// отправляет protocol prelude и склеивает клиента с backend. На вход сюда
/// попадает только уже защищённый или явно разрешённый открытый канал.
pub(super) async fn authenticated_tunnel<S, U>(
    io: &mut S,
    upstream: &mut U,
    attempt: &Attempt,
    client_peer: SocketAddr,
    session: &Session,
    shutdown: &CancellationToken,
    reject: &str,
) -> Action
where
    S: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if session.proxy_protocol_out {
        let header = mail_proxy_v1_header(client_peer, attempt.local_addr);
        let wrote = timeout(session.command_timeout, upstream.write_all(&header)).await;
        let failed = match wrote {
            Ok(Ok(())) => None,
            Err(_) => Some("timeout"),
            Ok(Err(_)) => Some("io"),
        };
        if let Some(kind) = failed {
            let _ = send(io, reject, session.command_timeout).await;
            return Action::Stop(End::error(kind));
        }
    }
    let wrote = timeout(
        session.command_timeout,
        upstream.write_all(&attempt.prelude),
    )
    .await;
    let failed = match wrote {
        Ok(Ok(())) => None,
        Err(_) => Some("timeout"),
        Ok(Err(_)) => Some("io"),
    };
    if let Some(kind) = failed {
        let _ = send(io, reject, session.command_timeout).await;
        return Action::Stop(End::error(kind));
    }
    let mut tunnel_span = trace::start_child("mail.tunnel", SpanKind::Client);
    let recording = trace::current().is_some_and(|context| context.is_recording());
    let report = splice(io, upstream, session.proxy_timeout, shutdown, recording).await;
    if tunnel_span.is_recording() {
        tunnel_span.set_i64("bytes_tx", saturating_i64(report.bytes_tx));
        tunnel_span.set_i64("bytes_rx", saturating_i64(report.bytes_rx));
    }
    apply_end(&mut tunnel_span, report.end);
    tunnel_span.finish_with(report.end.outcome);
    Action::Stop(report.end)
}

pub(super) async fn splice<C, U>(
    client: &mut C,
    upstream: &mut U,
    limit: Duration,
    shutdown: &CancellationToken,
    recording: bool,
) -> TunnelReport
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    if recording {
        let bytes_tx = Arc::new(AtomicU64::new(0));
        let bytes_rx = Arc::new(AtomicU64::new(0));
        let mut client = Counted {
            inner: client,
            read: Arc::clone(&bytes_tx),
            written: Arc::clone(&bytes_rx),
        };
        let end = tokio::select! {
            () = shutdown.cancelled() => End::aborted("cancel"),
            result = timeout(limit, tokio::io::copy_bidirectional(&mut client, upstream)) => {
                match result {
                    Ok(Ok(_)) => End::complete(),
                    Ok(Err(_)) => End::error("io"),
                    Err(_) => End::error("timeout"),
                }
            }
        };
        TunnelReport {
            end,
            bytes_tx: bytes_tx.load(Ordering::Relaxed),
            bytes_rx: bytes_rx.load(Ordering::Relaxed),
        }
    } else {
        let end = tokio::select! {
            () = shutdown.cancelled() => End::aborted("cancel"),
            result = timeout(limit, tokio::io::copy_bidirectional(client, upstream)) => {
                match result {
                    Ok(Ok((tx, rx))) => {
                        return TunnelReport { end: End::complete(), bytes_tx: tx, bytes_rx: rx };
                    }
                    Ok(Err(_)) => End::error("io"),
                    Err(_) => End::error("timeout"),
                }
            }
        };
        TunnelReport {
            end,
            bytes_tx: 0,
            bytes_rx: 0,
        }
    }
}
