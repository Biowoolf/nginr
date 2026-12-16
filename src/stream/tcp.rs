use super::variables::{apply_sets, resolve_dynamic_pass};
use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Copy)]
pub(super) struct End {
    pub(super) outcome: &'static str,
    pub(super) kind: Option<&'static str>,
}

impl End {
    pub(super) fn complete() -> Self {
        Self {
            outcome: "complete",
            kind: None,
        }
    }

    pub(super) fn error(kind: &'static str) -> Self {
        Self {
            outcome: "error",
            kind: Some(kind),
        }
    }

    pub(super) fn aborted(kind: &'static str) -> Self {
        Self {
            outcome: "aborted",
            kind: Some(kind),
        }
    }
}

pub(super) struct SessionReport {
    pub(super) end: End,
    pub(super) bytes_tx: u64,
    pub(super) bytes_rx: u64,
    pub(super) upstream: Option<String>,
}

pub(super) fn report(end: End) -> SessionReport {
    SessionReport {
        end,
        bytes_tx: 0,
        bytes_rx: 0,
        upstream: None,
    }
}

pub(super) fn apply_end(span: &mut trace::Span, end: End) {
    if !span.is_recording() {
        return;
    }
    if let Some(kind) = end.kind {
        span.set_str("error.kind", kind);
        if end.outcome == "error" {
            span.set_bool("error", true);
        }
    }
}

pub(super) fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Счётчик байтов для двух направлений `copy_bidirectional`. Создаётся
/// только при записываемом span; при выключенной трассировке путь старый.
pub(super) struct Counted<T> {
    inner: T,
    read: Arc<AtomicU64>,
    written: Arc<AtomicU64>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Counted<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
        if let Poll::Ready(Ok(())) = &poll {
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
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(added)) = &poll {
            if *added > 0 {
                this.written.fetch_add(*added as u64, Ordering::Relaxed);
            }
        }
        poll
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(super) enum Upstream {
    Tcp(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

pub(super) struct Ahead<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

pub(super) struct Busy(Arc<AtomicUsize>);

impl Busy {
    pub(super) fn enter(active: &Arc<AtomicUsize>) -> Self {
        active.fetch_add(1, Ordering::SeqCst);
        Self(Arc::clone(active))
    }
}

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncRead for Ahead<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let n = (this.prefix.len() - this.pos).min(buf.remaining());
            buf.put_slice(&this.prefix[this.pos..this.pos + n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<T: AsyncRead + AsyncWrite + Unpin> AsyncWrite for Ahead<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub async fn drive(incoming: Incoming, shutdown: CancellationToken, active: Arc<AtomicUsize>) {
    let _busy = Busy::enter(&active);
    match incoming {
        Incoming::Tcp { socket, peer, meta } => {
            let local = socket.local_addr().ok();
            let Some(setup) = meta.tls.clone() else {
                drive_session(socket, peer, local, meta, shutdown, "tcp", None).await;
                return;
            };
            // Терминация TLS выполняется до выбора server/virtual host и до
            // подключения к апстриму: ошибка/таймаут рукопожатия закрывает
            // соединение и не открывает backend.
            if let Some((stream, sni)) =
                accept_stream_tls(socket, &setup, meta.handshake_timeout, peer).await
            {
                drive_session(stream, peer, local, meta, shutdown, "tcp", sni).await;
            }
        }
        #[cfg(unix)]
        Incoming::Unix { socket, peer, meta } => {
            drive_session(socket, peer, None, meta, shutdown, "unix", None).await
        }
    }
}

async fn accept_stream_tls(
    socket: TcpStream,
    setup: &crate::tls::TlsSetup,
    wait: Duration,
    peer: SocketAddr,
) -> Option<(tokio_rustls::server::TlsStream<TcpStream>, Option<String>)> {
    let mut handshake = trace::start_root("tls.handshake", 0);
    if handshake.is_recording() {
        handshake.set_str("network", "tcp");
        handshake.set_bool("mtls", setup.client_auth);
    }
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&setup.config));
    match timeout(wait, acceptor.accept(socket)).await {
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
            let sni = stream
                .get_ref()
                .1
                .server_name()
                .map(|name| name.to_string());
            Some((stream, sni))
        }
        Ok(Err(err)) => {
            if handshake.is_recording() {
                handshake.record_error("tls");
            }
            handshake.finish_with("error");
            tracing::debug!(%peer, %err, "stream tls");
            None
        }
        Err(_) => {
            if handshake.is_recording() {
                handshake.record_error("timeout");
            }
            handshake.finish_with("error");
            tracing::debug!(%peer, "stream tls timeout");
            None
        }
    }
}

pub(super) async fn drive_session<C>(
    client: C,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    meta: Meta,
    shutdown: CancellationToken,
    network: &'static str,
    tls_sni: Option<String>,
) where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut span = trace::start_root("stream.session", 0);
    if span.is_recording() {
        span.set_bool("background", true);
        span.set_str("network", network);
        if network == "tcp" {
            span.set_str("client.addr", peer.to_string());
        }
    }
    let context = span.context();
    let recording = span.is_recording();
    let result = trace::in_context(
        context,
        drive_io(client, peer, local, meta, shutdown, recording, tls_sni),
    )
    .await;
    if span.is_recording() {
        span.set_i64("bytes_tx", saturating_i64(result.bytes_tx));
        span.set_i64("bytes_rx", saturating_i64(result.bytes_rx));
        if let Some(upstream) = &result.upstream {
            span.set_str("upstream", upstream.clone());
        }
    }
    apply_end(&mut span, result.end);
    span.finish_with(result.end.outcome);
}

pub(super) async fn drive_io<C>(
    mut client: C,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    meta: Meta,
    shutdown: CancellationToken,
    recording: bool,
    tls_sni: Option<String>,
) -> SessionReport
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    if meta.seats.is_empty() {
        return report(End::aborted("empty"));
    }
    tracing::debug!(%peer, "поток");
    let header_ip = if meta.proxy_protocol {
        let wait = protocol_wait(&meta);
        match read_proxy(&mut client, wait).await {
            Ok(ip) => Some(ip),
            Err(()) => return report(End::error("proxy_protocol")),
        }
    } else {
        None
    };
    let (prefix, sni) = if meta.preread {
        let mut child = trace::start_child("stream.preread", SpanKind::Internal);
        match preread(&mut client, protocol_wait(&meta)).await {
            Ok((prefix, sni)) => {
                if child.is_recording() {
                    child.set_i64("bytes", saturating_i64(prefix.len() as u64));
                    child.set_bool("sni_found", sni.is_some());
                }
                child.finish_with("complete");
                (prefix, sni)
            }
            Err(_) => {
                if child.is_recording() {
                    child.record_error("io");
                }
                child.finish_with("error");
                return report(End::error("io"));
            }
        }
    } else {
        (Vec::new(), tls_sni)
    };
    let virt = select_seat(&meta.seats, sni.as_deref()).virt.clone();
    if meta.proxy_protocol && !peer_trusted(&virt.access, peer.ip()) {
        return report(End::error("access"));
    }
    let mut headers = HeaderMap::new();
    if let Some(Some(ip)) = header_ip {
        if let Ok(value) = HeaderValue::from_str(&ip.to_string()) {
            headers.insert(HeaderName::from_static("x-real-ip"), value);
        }
    }
    let Some(_guard) = admit(&virt, peer.ip(), &headers) else {
        return report(End::error("access"));
    };
    let context = ReturnContext {
        peer,
        local,
        server_name: virt.names.first().map(String::as_str).unwrap_or(""),
        sni: sni.as_deref(),
    };
    // nginx stream rewrite: set выполняется до return/proxy_pass в порядке
    // конфигурации. Каждое соединение получает собственный кэш map/geo.
    let Ok(mut variables) = apply_sets(&virt.var_catalog, &virt.sets, &context) else {
        return report(End::error("variables"));
    };
    if let Some(reply) = &virt.reply {
        let bytes = reply.expand_with(&mut variables);
        let mut report = reply_to_client(&mut client, &bytes, &shutdown).await;
        report.bytes_rx = prefix.len() as u64;
        return report;
    }
    let Some(configured_pass) = &virt.pass else {
        return report(End::error("no_upstream"));
    };
    let dynamic_pass;
    let pass = match configured_pass {
        Pass::Dynamic(template) => {
            let Ok(text) = variables.expand(template) else {
                return report(End::error("variables"));
            };
            match resolve_dynamic_pass(&text) {
                Ok(resolved) => {
                    // Как и для литерального proxy_pass unix:, TLS к
                    // unix-сокету не поддерживается.
                    if matches!(&resolved, Pass::Unix(_)) && virt.proxy_tls.is_some() {
                        tracing::debug!(
                            "stream dynamic proxy_pass: proxy_ssl несовместим с unix:path"
                        );
                        return report(End::error("upstream"));
                    }
                    dynamic_pass = resolved;
                    &dynamic_pass
                }
                Err(kind) => {
                    tracing::debug!(
                        upstream = %text,
                        "stream dynamic proxy_pass: ожидается литеральный IP:port или unix:path"
                    );
                    return report(End::error(kind));
                }
            }
        }
        pass => pass,
    };
    let mut connect_span = trace::start_child("stream.connect", SpanKind::Client);
    match open_upstream(
        pass,
        virt.connect_timeout,
        virt.next_upstream,
        virt.proxy_tls.as_deref(),
    )
    .await
    {
        Ok(upstream) => {
            let name = if connect_span.is_recording() {
                Some(upstream_label(&upstream))
            } else {
                None
            };
            if connect_span.is_recording() {
                if let Some(name) = &name {
                    connect_span.set_str("upstream", name.clone());
                }
            }
            connect_span.finish_with("complete");
            let mut report = match upstream {
                Upstream::Tcp(stream) => {
                    splice(
                        client,
                        prefix,
                        stream,
                        virt.session_timeout,
                        &shutdown,
                        recording,
                    )
                    .await
                }
                Upstream::Tls(stream) => {
                    splice(
                        client,
                        prefix,
                        *stream,
                        virt.session_timeout,
                        &shutdown,
                        recording,
                    )
                    .await
                }
                #[cfg(unix)]
                Upstream::Unix(stream) => {
                    splice(
                        client,
                        prefix,
                        stream,
                        virt.session_timeout,
                        &shutdown,
                        recording,
                    )
                    .await
                }
            };
            report.upstream = name;
            report
        }
        Err(kind) => {
            if connect_span.is_recording() {
                connect_span.record_error(kind);
            }
            connect_span.finish_with("error");
            report(End::error(kind))
        }
    }
}

/// Таймер записи локального ответа. В nginx `return` не использует
/// `proxy_timeout`: после первой записи ожидание буфера ограничено 5 секундами.
const REPLY_WRITE_TIMEOUT: Duration = Duration::from_secs(5);

async fn send_reply<C>(client: &mut C, bytes: &[u8], written: &mut u64) -> std::io::Result<()>
where
    C: AsyncWrite + Unpin,
{
    for chunk in bytes.chunks(64 * 1024) {
        client.write_all(chunk).await?;
        *written += chunk.len() as u64;
    }
    client.shutdown().await
}

/// Пишет локальный ответ, закрывает запись (FIN) и не открывает апстрим.
pub(super) async fn reply_to_client<C>(
    client: &mut C,
    bytes: &[u8],
    shutdown: &CancellationToken,
) -> SessionReport
where
    C: AsyncRead + AsyncWrite + Unpin,
{
    let mut written = 0u64;
    let outcome = tokio::select! {
        () = shutdown.cancelled() => None,
        result = timeout(
            REPLY_WRITE_TIMEOUT,
            send_reply(client, bytes, &mut written),
        ) => Some(result),
    };
    let end = match outcome {
        None => End::aborted("cancel"),
        Some(Ok(Ok(()))) => End::complete(),
        Some(Ok(Err(_))) => End::error("io"),
        Some(Err(_)) => End::error("timeout"),
    };
    if end.outcome == "complete" {
        // FIN уже отправлен. Коротко вычитываем то, что клиент успел прислать
        // до ответа: иначе close с непрочитанным буфером может дать RST и
        // оборвать доставку локального ответа.
        let mut sink = [0u8; 4096];
        let _ = timeout(Duration::from_millis(200), async {
            loop {
                match client.read(&mut sink).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        })
        .await;
    }
    SessionReport {
        end,
        bytes_tx: written,
        bytes_rx: 0,
        upstream: None,
    }
}

pub(super) fn upstream_label(upstream: &Upstream) -> String {
    match upstream {
        Upstream::Tcp(stream) => stream
            .peer_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "tcp".to_string()),
        Upstream::Tls(stream) => stream
            .get_ref()
            .0
            .peer_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "tls".to_string()),
        #[cfg(unix)]
        Upstream::Unix(_) => "unix".to_string(),
    }
}

pub(super) async fn open_upstream(
    pass: &Pass,
    limit: Duration,
    next: bool,
    tls: Option<&crate::tls::TlsClientProfile>,
) -> Result<Upstream, &'static str> {
    match pass {
        Pass::Direct(addr) => open_peer(std::slice::from_ref(addr), limit, next, tls).await,
        Pass::Group(group) => open_peer(&group.live_addrs(), limit, next, tls).await,
        Pass::Unix(path) => open_unix_pass(path, limit).await,
        // Динамический proxy_pass разрешается в drive_io/forward_udp до
        // вызова open_upstream.
        Pass::Dynamic(_) => Err("no_upstream"),
    }
}

/// Открыть TCP-соединение к одному из кандидатов и, если задан профиль,
/// выполнить TLS-клиентское рукопожатие до передачи данных приложения.
/// Ошибка рукопожатия у одного peer не отдаёт ему ни байта payload и при
/// `proxy_next_upstream on` даёт шанс следующему адресу.
async fn open_peer(
    addrs: &[SocketAddr],
    limit: Duration,
    next: bool,
    tls: Option<&crate::tls::TlsClientProfile>,
) -> Result<Upstream, &'static str> {
    if addrs.is_empty() {
        return Err("no_upstream");
    }
    let Some(profile) = tls else {
        return open_tcp(addrs, limit, next).await.map(Upstream::Tcp);
    };
    let count = if next { addrs.len() } else { 1 };
    let mut failure = "no_upstream";
    for addr in addrs.iter().take(count) {
        match timeout(limit, async {
            let stream = TcpStream::connect(*addr).await?;
            crate::http::disable_nagle(&stream);
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&profile.config));
            connector.connect(profile.name.clone(), stream).await
        })
        .await
        {
            Ok(Ok(stream)) => return Ok(Upstream::Tls(Box::new(stream))),
            Ok(Err(_)) => failure = "tls",
            Err(_) => failure = "timeout",
        }
    }
    Err(failure)
}

#[cfg(unix)]
pub(super) async fn open_unix_pass(
    path: &std::path::Path,
    limit: Duration,
) -> Result<Upstream, &'static str> {
    open_unix(path, limit).await.map(Upstream::Unix)
}

#[cfg(not(unix))]
pub(super) async fn open_unix_pass(
    path: &std::path::Path,
    limit: Duration,
) -> Result<Upstream, &'static str> {
    let _ = (path, limit);
    Err("no_upstream")
}

pub(super) async fn open_tcp(
    addrs: &[SocketAddr],
    limit: Duration,
    next: bool,
) -> Result<TcpStream, &'static str> {
    if addrs.is_empty() {
        return Err("no_upstream");
    }
    let count = if next { addrs.len() } else { 1 };
    let mut failure = "no_upstream";
    for addr in addrs.iter().take(count) {
        match timeout(limit, TcpStream::connect(*addr)).await {
            Ok(Ok(stream)) => {
                crate::http::disable_nagle(&stream);
                return Ok(stream);
            }
            Ok(Err(_)) => failure = "connect",
            Err(_) => failure = "timeout",
        }
    }
    Err(failure)
}

#[cfg(unix)]
pub(super) async fn open_unix(
    path: &std::path::Path,
    limit: Duration,
) -> Result<tokio::net::UnixStream, &'static str> {
    match timeout(limit, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(_)) => Err("connect"),
        Err(_) => Err("timeout"),
    }
}

pub(super) async fn splice<C, U>(
    client: C,
    prefix: Vec<u8>,
    mut upstream: U,
    session: Duration,
    shutdown: &CancellationToken,
    recording: bool,
) -> SessionReport
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    let mut client = Ahead {
        prefix,
        pos: 0,
        inner: client,
    };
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
            result = timeout(session, tokio::io::copy_bidirectional(&mut client, &mut upstream)) => {
                match result {
                    Ok(Ok(_)) => End::complete(),
                    Ok(Err(_)) => End::error("io"),
                    Err(_) => End::error("timeout"),
                }
            }
        };
        SessionReport {
            end,
            bytes_tx: bytes_tx.load(Ordering::Relaxed),
            bytes_rx: bytes_rx.load(Ordering::Relaxed),
            upstream: None,
        }
    } else {
        let end = tokio::select! {
            () = shutdown.cancelled() => End::aborted("cancel"),
            result = timeout(session, tokio::io::copy_bidirectional(&mut client, &mut upstream)) => {
                match result {
                    Ok(Ok((tx, rx))) => {
                        return SessionReport {
                            end: End::complete(),
                            bytes_tx: tx,
                            bytes_rx: rx,
                            upstream: None,
                        };
                    }
                    Ok(Err(_)) => End::error("io"),
                    Err(_) => End::error("timeout"),
                }
            }
        };
        SessionReport {
            end,
            bytes_tx: 0,
            bytes_rx: 0,
            upstream: None,
        }
    }
}
