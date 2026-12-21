use super::variables::{
    apply_sets, emit_access_log, resolve_dynamic_pass, StreamVars, UpstreamAttempt,
};
use super::*;
use std::future::Future;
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
    /// Итоговый `$status` сессии (nginx stream: 200/400/403/500/502/503).
    pub(super) status: u16,
    pub(super) bytes_tx: u64,
    pub(super) bytes_rx: u64,
    pub(super) upstream: Option<String>,
    /// Байты, отправленные клиенту (`$bytes_sent`).
    pub(super) log_bytes_sent: u64,
    /// Байты, принятые от клиента (`$bytes_received`).
    pub(super) log_bytes_received: u64,
    /// Переменные сессии для лог-фазы; `None` — сессия завершилась до
    /// выбора server (тогда лог пишется по default server этого listen).
    pub(super) vars: Option<StreamVars>,
    /// Действующий набор `access_log` выбранного server (`Some(vec![])` —
    /// явный `off`); `None` — server ещё не выбран.
    pub(super) logs: Option<Vec<Arc<AccessLogSink>>>,
    /// Попытки подключения к upstream (для `$upstream_*`).
    pub(super) attempts: Vec<UpstreamAttempt>,
}

pub(super) fn report(end: End) -> SessionReport {
    SessionReport {
        end,
        // Обычный конец и отмена — 200; любая внутренняя ошибка по
        // умолчанию 500. Явные 400/403/502 выставляются вызывающим.
        status: if end.outcome == "error" { 500 } else { 200 },
        bytes_tx: 0,
        bytes_rx: 0,
        upstream: None,
        log_bytes_sent: 0,
        log_bytes_received: 0,
        vars: None,
        logs: None,
        attempts: Vec::new(),
    }
}

impl SessionReport {
    fn status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }
}

/// Привязать к отчёту переменные сессии и действующий набор логов server'а.
fn with_session(mut report: SessionReport, vars: StreamVars, virt: &Virt) -> SessionReport {
    report.vars = Some(vars);
    report.logs = Some(virt.access_logs.clone());
    report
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

/// Размер буфера одного направления. Как и nginx-буфер stream proxy, он
/// фиксирован: при лимите скорости чтение просто перестаёт опрашиваться,
/// поэтому backpressure доходит до источника и память остаётся ограниченной.
const COPY_BUFFER: usize = 16 * 1024;

/// Читающая половина с токен-бакетом (`proxy_upload_rate` для client→upstream,
/// `proxy_download_rate` для upstream→client). Ноль — без ограничения.
/// Бакет стартует пустым, чтобы лимит нельзя было обойти стартовым burst'ом.
/// Любое успешное чтение/запись отмечается в общем `activity`, по которому
/// `IdleTimeout` перезаряжает таймер неактивности.
struct PacedReader<R> {
    inner: R,
    rate: u64,
    tokens: u64,
    last: std::time::Instant,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    tmp: Vec<u8>,
    activity: Arc<AtomicU64>,
}

impl<R: AsyncRead + Unpin> PacedReader<R> {
    fn new(inner: R, rate: u64, activity: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            rate,
            tokens: 0,
            last: std::time::Instant::now(),
            sleep: None,
            tmp: if rate > 0 {
                vec![0u8; COPY_BUFFER]
            } else {
                Vec::new()
            },
            activity,
        }
    }

    fn refill(&mut self) {
        let now = std::time::Instant::now();
        let nanos = now.saturating_duration_since(self.last).as_nanos();
        if nanos == 0 {
            return;
        }
        let added = nanos.saturating_mul(u128::from(self.rate)) / 1_000_000_000u128;
        if added == 0 {
            // Сохраняем дробный остаток времени до следующего целого токена.
            return;
        }
        self.last = now;
        let add = added.min(u128::from(u64::MAX)) as u64;
        self.tokens = self.tokens.saturating_add(add).min(self.rate);
    }

    /// Есть ли токен на чтение. Иначе регистрирует таймер до следующего
    /// целого байта и возвращает false.
    fn budget(&mut self, cx: &mut Context<'_>) -> bool {
        loop {
            self.refill();
            if self.tokens > 0 {
                self.sleep = None;
                return true;
            }
            if let Some(timer) = self.sleep.as_mut() {
                if timer.as_mut().poll(cx).is_ready() {
                    self.sleep = None;
                } else {
                    return false;
                }
            }
            self.refill();
            if self.tokens > 0 {
                self.sleep = None;
                return true;
            }
            let rate = self.rate.max(1) as u128;
            let nanos = 1_000_000_000u128.div_ceil(rate).min(u128::from(u64::MAX)) as u64;
            let mut timer = Box::pin(tokio::time::sleep(Duration::from_nanos(nanos.max(1))));
            match timer.as_mut().poll(cx) {
                Poll::Ready(()) => self.sleep = None,
                Poll::Pending => {
                    self.sleep = Some(timer);
                    return false;
                }
            }
        }
    }
}

impl<R: AsyncRead + Unpin> AsyncRead for PacedReader<R> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.rate == 0 {
            let before = buf.filled().len();
            let poll = Pin::new(&mut this.inner).poll_read(cx, buf);
            if let Poll::Ready(Ok(())) = &poll {
                if buf.filled().len() > before {
                    this.activity.fetch_add(1, Ordering::Relaxed);
                }
            }
            return poll;
        }
        if buf.remaining() == 0 {
            return Poll::Ready(Ok(()));
        }
        if !this.budget(cx) {
            return Poll::Pending;
        }
        let allowed = usize::try_from(this.tokens)
            .unwrap_or(usize::MAX)
            .min(buf.remaining())
            .min(this.tmp.len());
        debug_assert!(allowed > 0);
        let result = {
            let mut tmp = ReadBuf::new(&mut this.tmp[..allowed]);
            Pin::new(&mut this.inner)
                .poll_read(cx, &mut tmp)
                .map(|result| result.map(|()| tmp.filled().len()))
        };
        match result {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Ready(Ok(0)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(n)) => {
                buf.put_slice(&this.tmp[..n]);
                this.tokens = this.tokens.saturating_sub(n as u64);
                this.activity.fetch_add(1, Ordering::Relaxed);
                Poll::Ready(Ok(()))
            }
        }
    }
}

/// Записывающая половина: считает реально переданные байты и отмечает
/// активность для общего таймера простоя. Замирание записи (backpressure)
/// не считается активностью.
struct ActivityWriter<W> {
    inner: W,
    counter: Arc<AtomicU64>,
    activity: Arc<AtomicU64>,
}

impl<W> ActivityWriter<W> {
    fn new(inner: W, counter: Arc<AtomicU64>, activity: Arc<AtomicU64>) -> Self {
        Self {
            inner,
            counter,
            activity,
        }
    }
}

impl<W: AsyncWrite + Unpin> AsyncWrite for ActivityWriter<W> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = &poll {
            if *n > 0 {
                this.counter.fetch_add(*n as u64, Ordering::Relaxed);
                this.activity.fetch_add(1, Ordering::Relaxed);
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

/// `proxy_timeout`: таймер неактивности между последовательными операциями
/// чтения/записи в любом направлении. Ноль выключает таймер. Внешний future
/// перезаряжает `Sleep` при каждом изменении счётчика активности, поэтому
/// длинная, но активная сессия не обрывается по общему deadline.
struct IdleTimeout<F> {
    inner: Pin<Box<F>>,
    timeout: Duration,
    sleep: Option<Pin<Box<tokio::time::Sleep>>>,
    activity: Arc<AtomicU64>,
    seen: u64,
}

impl<F: Future> IdleTimeout<F> {
    fn new(inner: F, timeout: Duration, activity: Arc<AtomicU64>) -> Self {
        Self {
            inner: Box::pin(inner),
            timeout,
            sleep: None,
            activity,
            seen: 0,
        }
    }

    fn arm(&mut self) {
        if self.timeout.is_zero() {
            return;
        }
        let current = self.activity.load(Ordering::Relaxed);
        if current == self.seen && self.sleep.is_some() {
            return;
        }
        self.seen = current;
        let deadline = tokio::time::Instant::now() + self.timeout;
        match self.sleep.as_mut() {
            Some(timer) => timer.as_mut().reset(deadline),
            None => self.sleep = Some(Box::pin(tokio::time::sleep_until(deadline))),
        }
    }
}

impl<F: Future> Future for IdleTimeout<F> {
    type Output = Result<F::Output, ()>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.get_mut();
        if this.timeout.is_zero() {
            return this.inner.as_mut().poll(cx).map(Ok);
        }
        this.arm();
        match this.inner.as_mut().poll(cx) {
            Poll::Ready(value) => return Poll::Ready(Ok(value)),
            Poll::Pending => {}
        }
        // Внутренний future мог выполнить чтение/запись и вернуть Pending.
        this.arm();
        if let Some(timer) = this.sleep.as_mut() {
            if timer.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(()));
            }
        }
        Poll::Pending
    }
}

#[derive(Clone, Copy)]
pub(super) struct SpliceOptions {
    pub(super) idle_timeout: Duration,
    pub(super) upload_rate: u64,
    pub(super) download_rate: u64,
    pub(super) half_close: bool,
}

/// Таймаут операции; `0` в nginx-слотах означает отсутствие таймера.
pub(super) async fn limited<F: Future>(
    limit: Duration,
    future: F,
) -> Result<F::Output, tokio::time::error::Elapsed> {
    if limit.is_zero() {
        Ok(future.await)
    } else {
        timeout(limit, future).await
    }
}

async fn copy_one<R, W>(mut reader: R, mut writer: W) -> (std::io::Result<u64>, W)
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let result = tokio::io::copy(&mut reader, &mut writer).await;
    (result, writer)
}

/// Двунаправленная перекачка с независимыми лимитами скоростей. При
/// `proxy_half_close on` EOF одного направления вызывает `shutdown` только
/// пишущей половины получателя, а второе направление продолжает работать до
/// собственного EOF. При `off` (nginx default) первый EOF завершает сессию и
/// закрывает обе стороны.
async fn pump<C, U>(
    client: C,
    upstream: U,
    options: SpliceOptions,
    activity: Arc<AtomicU64>,
    bytes_tx: Arc<AtomicU64>,
    bytes_rx: Arc<AtomicU64>,
) -> std::io::Result<()>
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    let (client_read, client_write) = tokio::io::split(client);
    let (upstream_read, upstream_write) = tokio::io::split(upstream);
    let client_read = PacedReader::new(client_read, options.upload_rate, Arc::clone(&activity));
    let upstream_read =
        PacedReader::new(upstream_read, options.download_rate, Arc::clone(&activity));
    let upstream_write = ActivityWriter::new(upstream_write, bytes_tx, Arc::clone(&activity));
    let client_write = ActivityWriter::new(client_write, bytes_rx, Arc::clone(&activity));
    let mut up = Box::pin(copy_one(client_read, upstream_write));
    let mut down = Box::pin(copy_one(upstream_read, client_write));
    if options.half_close {
        tokio::select! {
            (result, mut upstream_write) = &mut up => {
                result?;
                upstream_write.shutdown().await?;
                drop(up);
                let (result, mut client_write) = down.await;
                result?;
                client_write.shutdown().await?;
                Ok(())
            }
            (result, mut client_write) = &mut down => {
                result?;
                client_write.shutdown().await?;
                drop(down);
                let (result, mut upstream_write) = up.await;
                result?;
                upstream_write.shutdown().await?;
                Ok(())
            }
        }
    } else {
        tokio::select! {
            (result, _upstream_write) = &mut up => result.map(|_| ()),
            (result, _client_write) = &mut down => result.map(|_| ()),
        }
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
            let started = Instant::now();
            let Some(setup) = meta.tls.clone() else {
                drive_session(socket, peer, local, meta, shutdown, "tcp", None, started).await;
                return;
            };
            // Терминация TLS выполняется до выбора server/virtual host и до
            // подключения к апстриму: ошибка/таймаут рукопожатия закрывает
            // соединение и не открывает backend.
            if let Some((stream, sni)) =
                accept_stream_tls(socket, &setup, meta.handshake_timeout, peer).await
            {
                drive_session(stream, peer, local, meta, shutdown, "tcp", sni, started).await;
            } else {
                // nginx: ngx_stream_ssl_handshake_handler финализирует
                // неудачное рукопожатие со статусом 500 и выполняет лог-фазу.
                // Байты приложения (после расшифровки) при этом нулевые.
                emit_access_log(
                    None,
                    &meta,
                    peer,
                    local,
                    None,
                    "TCP",
                    500,
                    0,
                    0,
                    Vec::new(),
                    started,
                    Instant::now(),
                );
            }
        }
        #[cfg(unix)]
        Incoming::Unix { socket, peer, meta } => {
            let started = Instant::now();
            drive_session(socket, peer, None, meta, shutdown, "unix", None, started).await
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
            let chain: Vec<Vec<u8>> = stream
                .get_ref()
                .1
                .peer_certificates()
                .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
                .unwrap_or_default();
            if !setup.verify_client_ocsp(&chain).await {
                if handshake.is_recording() {
                    handshake.record_error("tls");
                }
                handshake.finish_with("error");
                tracing::debug!(%peer, "stream tls ocsp");
                return None;
            }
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

#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_session<C>(
    client: C,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    meta: Meta,
    shutdown: CancellationToken,
    network: &'static str,
    tls_sni: Option<String>,
    started: Instant,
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
    let fallback_sni = tls_sni.clone();
    let mut result = trace::in_context(
        context,
        drive_io(client, peer, local, &meta, shutdown, recording, tls_sni),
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
    let finished = Instant::now();
    let selected = result.vars.take().map(|vars| (vars, result.logs.take()));
    emit_access_log(
        selected,
        &meta,
        peer,
        local,
        fallback_sni.as_deref(),
        "TCP",
        result.status,
        result.log_bytes_sent,
        result.log_bytes_received,
        std::mem::take(&mut result.attempts),
        started,
        finished,
    );
}

pub(super) async fn drive_io<C>(
    mut client: C,
    peer: SocketAddr,
    local: Option<SocketAddr>,
    meta: &Meta,
    shutdown: CancellationToken,
    recording: bool,
    tls_sni: Option<String>,
) -> SessionReport
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
{
    if meta.seats.is_empty() {
        return report(End::aborted("empty")).status(500);
    }
    tracing::debug!(%peer, "поток");
    let header_ip = if meta.proxy_protocol {
        let wait = protocol_wait(meta);
        match read_proxy(&mut client, wait).await {
            Ok(ip) => Some(ip),
            Err(()) => return report(End::error("proxy_protocol")).status(400),
        }
    } else {
        None
    };
    let (prefix, sni) = if meta.preread {
        let mut child = trace::start_child("stream.preread", SpanKind::Internal);
        match preread(&mut client, protocol_wait(meta)).await {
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
    let context = ReturnContext {
        peer,
        local,
        server_name: virt.names.first().map(String::as_str).unwrap_or(""),
        sni: sni.as_deref(),
    };
    if meta.proxy_protocol && !peer_trusted(&virt.access, peer.ip()) {
        let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &context);
        vars.set_protocol("TCP");
        return with_session(report(End::error("access")).status(403), vars, &virt);
    }
    let mut headers = HeaderMap::new();
    if let Some(Some(ip)) = header_ip {
        if let Ok(value) = HeaderValue::from_str(&ip.to_string()) {
            headers.insert(HeaderName::from_static("x-real-ip"), value);
        }
    }
    let _guard = match admit(&virt, peer.ip(), &headers) {
        Ok(guard) => guard,
        Err(status) => {
            // allow/deny завершает сессию 403, limit_conn — 503; set-фаза до
            // access-фазы не выполняется, поэтому переменные свежие.
            let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &context);
            vars.set_protocol("TCP");
            return with_session(report(End::error("access")).status(status), vars, &virt);
        }
    };
    // nginx stream rewrite: set выполняется до return/proxy_pass в порядке
    // конфигурации. Каждое соединение получает собственный кэш map/geo.
    let mut variables = match apply_sets(Arc::clone(&virt.var_catalog), &virt.sets, &context) {
        Ok(variables) => variables,
        Err(()) => {
            let mut vars = StreamVars::new(Arc::clone(&virt.var_catalog), &context);
            vars.set_protocol("TCP");
            return with_session(report(End::error("variables")), vars, &virt);
        }
    };
    variables.set_protocol("TCP");
    if let Some(reply) = &virt.reply {
        let bytes = reply.expand_with(&mut variables);
        let mut report = reply_to_client(&mut client, &bytes, &shutdown).await;
        report.bytes_rx = report.bytes_rx.saturating_add(prefix.len() as u64);
        report.log_bytes_received = report
            .log_bytes_received
            .saturating_add(prefix.len() as u64);
        return with_session(report, variables, &virt);
    }
    let Some(configured_pass) = &virt.pass else {
        return with_session(report(End::error("no_upstream")), variables, &virt);
    };
    let dynamic_pass;
    let pass = match configured_pass {
        Pass::Dynamic(template) => {
            let Ok(text) = variables.expand(template) else {
                return with_session(report(End::error("variables")), variables, &virt);
            };
            match resolve_dynamic_pass(&text) {
                Ok(resolved) => {
                    // Как и для литерального proxy_pass unix:, TLS к
                    // unix-сокету не поддерживается.
                    if matches!(&resolved, Pass::Unix(_)) && virt.proxy_tls.is_some() {
                        tracing::debug!(
                            "stream dynamic proxy_pass: proxy_ssl несовместим с unix:path"
                        );
                        return with_session(report(End::error("upstream")), variables, &virt);
                    }
                    dynamic_pass = resolved;
                    &dynamic_pass
                }
                Err(kind) => {
                    tracing::debug!(
                        upstream = %text,
                        "stream dynamic proxy_pass: ожидается литеральный IP:port или unix:path"
                    );
                    return with_session(report(End::error(kind)), variables, &virt);
                }
            }
        }
        pass => pass,
    };
    let bind = match resolve_stream_bind(virt.bind.as_ref(), &mut variables) {
        Ok(bind) => bind,
        Err(()) => {
            tracing::debug!("stream proxy_bind: раскрытие не дало литеральный адрес");
            return with_session(report(End::error("upstream")).status(502), variables, &virt);
        }
    };
    let mut connect_span = trace::start_child("stream.connect", SpanKind::Client);
    let mut attempts = Vec::new();
    match open_upstream_logged(
        pass,
        virt.connect_timeout,
        virt.next_upstream,
        virt.proxy_tls.as_deref(),
        StreamBind {
            local: bind,
            keepalive: virt.socket_keepalive,
            transparent: virt.bind_transparent,
        },
        &mut attempts,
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
            let options = SpliceOptions {
                idle_timeout: virt.session_timeout,
                upload_rate: virt.upload_rate,
                download_rate: virt.download_rate,
                half_close: virt.half_close,
            };
            let mut report = match upstream {
                Upstream::Tcp(stream) => {
                    splice(client, prefix, stream, options, &shutdown, recording).await
                }
                Upstream::Tls(stream) => {
                    splice(client, prefix, *stream, options, &shutdown, recording).await
                }
                #[cfg(unix)]
                Upstream::Unix(stream) => {
                    splice(client, prefix, stream, options, &shutdown, recording).await
                }
            };
            report.upstream = name;
            // Единственная успешная попытка получает байты приложения:
            // upstream_bytes_sent — клиент→upstream, upstream_bytes_received —
            // upstream→клиент. Неудачные попытки остаются с нулями.
            if let Some(attempt) = attempts.last_mut() {
                attempt.bytes_sent = report.log_bytes_received;
                attempt.bytes_received = report.log_bytes_sent;
            }
            report.attempts = attempts;
            with_session(report, variables, &virt)
        }
        Err(kind) => {
            if connect_span.is_recording() {
                connect_span.record_error(kind);
            }
            connect_span.finish_with("error");
            // nginx: исчерпанные попытки подключения / нет живых upstream —
            // 502; $upstream_addr и времена всё ещё содержат попытки.
            let mut report = report(End::error(kind)).status(502);
            report.attempts = attempts;
            with_session(report, variables, &virt)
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
    let mut drained = 0u64;
    let outcome = tokio::select! {
        () = shutdown.cancelled() => None,
        result = timeout(
            REPLY_WRITE_TIMEOUT,
            send_reply(client, bytes, &mut written),
        ) => Some(result),
    };
    // nginx stream: таймаут записи/остановка завершают сессию как 200,
    // ошибка записи top filter — 500.
    let (status, end) = match outcome {
        None => (200, End::aborted("cancel")),
        Some(Ok(Ok(()))) => (200, End::complete()),
        Some(Ok(Err(_))) => (500, End::error("io")),
        Some(Err(_)) => (200, End::error("timeout")),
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
                    Ok(n) => drained = drained.saturating_add(n as u64),
                }
            }
        })
        .await;
    }
    SessionReport {
        end,
        status,
        bytes_tx: written,
        bytes_rx: drained,
        upstream: None,
        log_bytes_sent: written,
        log_bytes_received: drained,
        vars: None,
        logs: None,
        attempts: Vec::new(),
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

#[derive(Clone, Copy)]
pub(super) struct StreamBind {
    pub(super) local: Option<crate::proxy::ProxyBind>,
    pub(super) keepalive: bool,
    pub(super) transparent: bool,
}

#[cfg(test)]
pub(super) async fn open_upstream(
    pass: &Pass,
    limit: Duration,
    next: bool,
    tls: Option<&crate::tls::TlsClientProfile>,
    bind: StreamBind,
) -> Result<Upstream, &'static str> {
    let mut attempts = Vec::new();
    open_upstream_logged(pass, limit, next, tls, bind, &mut attempts).await
}

/// То же, что `open_upstream`, но с журналом всех попыток для `$upstream_*`.
pub(super) async fn open_upstream_logged(
    pass: &Pass,
    limit: Duration,
    next: bool,
    tls: Option<&crate::tls::TlsClientProfile>,
    bind: StreamBind,
    attempts: &mut Vec<UpstreamAttempt>,
) -> Result<Upstream, &'static str> {
    match pass {
        Pass::Direct(addr) => {
            open_peer(std::slice::from_ref(addr), limit, next, tls, bind, attempts).await
        }
        Pass::Group(group) => {
            open_peer(&group.live_addrs(), limit, next, tls, bind, attempts).await
        }
        Pass::Unix(path) => open_unix_pass(path, limit, attempts).await,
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
    bind: StreamBind,
    attempts: &mut Vec<UpstreamAttempt>,
) -> Result<Upstream, &'static str> {
    if addrs.is_empty() {
        return Err("no_upstream");
    }
    let Some(profile) = tls else {
        return open_tcp(addrs, limit, next, bind, attempts)
            .await
            .map(Upstream::Tcp);
    };
    let count = if next { addrs.len() } else { 1 };
    let mut failure = "no_upstream";
    for addr in addrs.iter().take(count) {
        let started = Instant::now();
        match limited(limit, async {
            let stream =
                crate::proxy::connect_upstream(*addr, bind.local, bind.keepalive, bind.transparent)
                    .await?;
            crate::http::disable_nagle(&stream);
            let connector = tokio_rustls::TlsConnector::from(Arc::clone(&profile.config));
            connector.connect(profile.name.clone(), stream).await
        })
        .await
        {
            Ok(Ok(stream)) => {
                // nginx выставляет connect_time после завершения TLS-
                // рукопожатия, поэтому upstream_connect_time включает его.
                attempts.push(UpstreamAttempt::connected(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                return Ok(Upstream::Tls(Box::new(stream)));
            }
            Ok(Err(_)) => {
                attempts.push(UpstreamAttempt::failed(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                failure = "tls";
            }
            Err(_) => {
                attempts.push(UpstreamAttempt::failed(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                failure = "timeout";
            }
        }
    }
    Err(failure)
}

#[cfg(unix)]
pub(super) async fn open_unix_pass(
    path: &std::path::Path,
    limit: Duration,
    attempts: &mut Vec<UpstreamAttempt>,
) -> Result<Upstream, &'static str> {
    let started = Instant::now();
    match open_unix(path, limit).await {
        Ok(stream) => {
            attempts.push(UpstreamAttempt::connected(
                unix_peer_name(path),
                started,
                Instant::now(),
            ));
            Ok(Upstream::Unix(stream))
        }
        Err(kind) => {
            attempts.push(UpstreamAttempt::failed(
                unix_peer_name(path),
                started,
                Instant::now(),
            ));
            Err(kind)
        }
    }
}

#[cfg(not(unix))]
pub(super) async fn open_unix_pass(
    path: &std::path::Path,
    limit: Duration,
    attempts: &mut Vec<UpstreamAttempt>,
) -> Result<Upstream, &'static str> {
    let _ = limit;
    let started = Instant::now();
    attempts.push(UpstreamAttempt::failed(
        unix_peer_name(path),
        started,
        Instant::now(),
    ));
    Err("no_upstream")
}

/// `$upstream_addr` для unix-сокета в nginx — полное имя `unix:/path`.
fn unix_peer_name(path: &std::path::Path) -> String {
    format!("unix:{}", path.display())
}

pub(super) async fn open_tcp(
    addrs: &[SocketAddr],
    limit: Duration,
    next: bool,
    bind: StreamBind,
    attempts: &mut Vec<UpstreamAttempt>,
) -> Result<TcpStream, &'static str> {
    if addrs.is_empty() {
        return Err("no_upstream");
    }
    let count = if next { addrs.len() } else { 1 };
    let mut failure = "no_upstream";
    for addr in addrs.iter().take(count) {
        let started = Instant::now();
        match limited(limit, async {
            let stream =
                crate::proxy::connect_upstream(*addr, bind.local, bind.keepalive, bind.transparent)
                    .await?;
            crate::http::disable_nagle(&stream);
            Ok::<_, std::io::Error>(stream)
        })
        .await
        {
            Ok(Ok(stream)) => {
                attempts.push(UpstreamAttempt::connected(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                return Ok(stream);
            }
            Ok(Err(_)) => {
                attempts.push(UpstreamAttempt::failed(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                failure = "connect";
            }
            Err(_) => {
                attempts.push(UpstreamAttempt::failed(
                    addr.to_string(),
                    started,
                    Instant::now(),
                ));
                failure = "timeout";
            }
        }
    }
    Err(failure)
}

#[cfg(unix)]
pub(super) async fn open_unix(
    path: &std::path::Path,
    limit: Duration,
) -> Result<tokio::net::UnixStream, &'static str> {
    match limited(limit, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(_)) => Err("connect"),
        Err(_) => Err("timeout"),
    }
}

pub(super) async fn splice<C, U>(
    client: C,
    prefix: Vec<u8>,
    upstream: U,
    options: SpliceOptions,
    shutdown: &CancellationToken,
    _recording: bool,
) -> SessionReport
where
    C: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite + Unpin + Send,
{
    let client = Ahead {
        prefix,
        pos: 0,
        inner: client,
    };
    let activity = Arc::new(AtomicU64::new(0));
    let bytes_tx = Arc::new(AtomicU64::new(0));
    let bytes_rx = Arc::new(AtomicU64::new(0));
    let transfer = pump(
        client,
        upstream,
        options,
        Arc::clone(&activity),
        Arc::clone(&bytes_tx),
        Arc::clone(&bytes_rx),
    );
    let end = tokio::select! {
        () = shutdown.cancelled() => End::aborted("cancel"),
        result = IdleTimeout::new(transfer, options.idle_timeout, activity) => {
            match result {
                Ok(Ok(())) => End::complete(),
                Ok(Err(_)) => End::error("io"),
                Err(()) => End::error("timeout"),
            }
        }
    };
    let sent = bytes_rx.load(Ordering::Relaxed);
    let received = bytes_tx.load(Ordering::Relaxed);
    // `pump` стоит выше TLS-обёрток: считаются байты приложения после
    // расшифровки (как stream-переменные nginx, а не TLS-записи на проводе).
    SessionReport {
        end,
        // nginx завершает прокси-сессию как 200 и при RST/таймауте простоя:
        // 502 относится к неудачному выбору/подключению upstream.
        status: 200,
        bytes_tx: received,
        bytes_rx: sent,
        upstream: None,
        log_bytes_sent: sent,
        log_bytes_received: received,
        vars: None,
        logs: None,
        attempts: Vec::new(),
    }
}
