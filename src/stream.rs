//! Поток TCP и UDP. Это не HTTP: сессия не буферизуется и не разбирается как запрос.
//! `ssl_preread` только читает SNI из ClientHello и возвращает те же байты.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use futures_util::future::FutureExt;
use hyper::header::{HeaderMap, HeaderName, HeaderValue};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Semaphore;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::access::{self, Access};
use crate::proxy::Group;
use crate::trace::{self, SpanKind};

const MAX_DATAGRAM: usize = 64 * 1024;
const MAX_PREREAD: usize = 16 * 1024;
const PROXY_LIMIT: usize = 108;

#[derive(Clone, Copy)]
struct End {
    outcome: &'static str,
    kind: Option<&'static str>,
}

impl End {
    fn complete() -> Self {
        Self {
            outcome: "complete",
            kind: None,
        }
    }

    fn error(kind: &'static str) -> Self {
        Self {
            outcome: "error",
            kind: Some(kind),
        }
    }

    fn aborted(kind: &'static str) -> Self {
        Self {
            outcome: "aborted",
            kind: Some(kind),
        }
    }
}

struct SessionReport {
    end: End,
    bytes_tx: u64,
    bytes_rx: u64,
    upstream: Option<String>,
}

struct UdpReport {
    end: End,
    bytes_tx: u64,
    bytes_rx: u64,
    datagrams: u64,
}

fn report(end: End) -> SessionReport {
    SessionReport {
        end,
        bytes_tx: 0,
        bytes_rx: 0,
        upstream: None,
    }
}

fn apply_end(span: &mut trace::Span, end: End) {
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

fn saturating_i64(value: u64) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

/// Счётчик байтов для двух направлений `copy_bidirectional`. Создаётся
/// только при записываемом span; при выключенной трассировке путь старый.
struct Counted<T> {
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BindAddr {
    Inet { addr: SocketAddr, udp: bool },
    Unix(PathBuf),
}

#[derive(Clone)]
pub enum Pass {
    Direct(SocketAddr),
    Group(Arc<Group>),
    Unix(PathBuf),
}

impl std::fmt::Debug for Pass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct(addr) => formatter.debug_tuple("Direct").field(addr).finish(),
            Self::Group(_) => formatter.write_str("Group"),
            Self::Unix(path) => formatter.debug_tuple("Unix").field(path).finish(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Virt {
    pub names: Vec<String>,
    pub preread: bool,
    pub pass: Pass,
    pub connect_timeout: Duration,
    pub session_timeout: Duration,
    pub protocol_timeout: Duration,
    pub next_upstream: bool,
    pub access: Access,
}

#[derive(Debug, Clone)]
pub struct Seat {
    pub virt: Virt,
    pub default: bool,
}

#[derive(Debug, Clone)]
pub struct Spec {
    pub bind: BindAddr,
    pub proxy_protocol: bool,
    pub preread: bool,
    pub seats: Vec<Seat>,
}

#[derive(Debug, Clone, Default)]
pub struct Runtime {
    pub specs: Vec<Spec>,
}

#[derive(Clone)]
pub struct Meta {
    pub proxy_protocol: bool,
    pub preread: bool,
    pub seats: Arc<Vec<Seat>>,
}

enum Listener {
    Tcp(TcpListener),
    Udp(Arc<UdpSocket>),
    #[cfg(unix)]
    Unix(tokio::net::UnixListener),
}

pub struct Bound {
    listener: Listener,
    meta: Meta,
}

pub enum BindFail {
    Inet {
        addr: SocketAddr,
        source: std::io::Error,
    },
    Unix {
        path: String,
        source: std::io::Error,
    },
}

pub enum Incoming {
    Tcp {
        socket: TcpStream,
        peer: SocketAddr,
        meta: Meta,
    },
    #[cfg(unix)]
    Unix {
        socket: tokio::net::UnixStream,
        peer: SocketAddr,
        meta: Meta,
    },
}

enum Upstream {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(tokio::net::UnixStream),
}

struct Ahead<T> {
    prefix: Vec<u8>,
    pos: usize,
    inner: T,
}

struct Busy(Arc<AtomicUsize>);

impl Busy {
    fn enter(active: &Arc<AtomicUsize>) -> Self {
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

impl Bound {
    pub fn is_conn(&self) -> bool {
        !matches!(self.listener, Listener::Udp(_))
    }

    pub fn meta(&self) -> Meta {
        self.meta.clone()
    }

    pub fn udp(&self) -> Option<Arc<UdpSocket>> {
        if let Listener::Udp(socket) = &self.listener {
            Some(Arc::clone(socket))
        } else {
            None
        }
    }

    pub fn inet_addr(&self) -> Option<SocketAddr> {
        match &self.listener {
            Listener::Tcp(listener) => listener.local_addr().ok(),
            Listener::Udp(socket) => socket.local_addr().ok(),
            #[cfg(unix)]
            Listener::Unix(_) => None,
        }
    }
}

pub async fn bind_doors(runtime: &Runtime) -> Result<Vec<Bound>, BindFail> {
    let mut doors = Vec::with_capacity(runtime.specs.len());
    for spec in &runtime.specs {
        doors.push(bind_one(spec).await?);
    }
    Ok(doors)
}

async fn bind_one(spec: &Spec) -> Result<Bound, BindFail> {
    let meta = Meta {
        proxy_protocol: spec.proxy_protocol,
        preread: spec.preread,
        seats: Arc::new(spec.seats.clone()),
    };
    let listener = match &spec.bind {
        BindAddr::Inet { addr, udp: false } => {
            let listener = TcpListener::bind(*addr)
                .await
                .map_err(|source| BindFail::Inet {
                    addr: *addr,
                    source,
                })?;
            Listener::Tcp(listener)
        }
        BindAddr::Inet { addr, udp: true } => {
            let socket = UdpSocket::bind(*addr)
                .await
                .map_err(|source| BindFail::Inet {
                    addr: *addr,
                    source,
                })?;
            Listener::Udp(Arc::new(socket))
        }
        BindAddr::Unix(path) => bind_unix_listener(path)?,
    };
    Ok(Bound { listener, meta })
}

#[cfg(unix)]
fn bind_unix_listener(path: &std::path::Path) -> Result<Listener, BindFail> {
    Ok(Listener::Unix(bind_unix(path)?))
}

#[cfg(not(unix))]
fn bind_unix_listener(path: &std::path::Path) -> Result<Listener, BindFail> {
    Err(BindFail::Unix {
        path: path.display().to_string(),
        source: std::io::Error::new(std::io::ErrorKind::Unsupported, "unix"),
    })
}

#[cfg(unix)]
fn bind_unix(path: &std::path::Path) -> Result<tokio::net::UnixListener, BindFail> {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(source) => {
            return Err(BindFail::Unix {
                path: path.display().to_string(),
                source,
            });
        }
    }
    tokio::net::UnixListener::bind(path).map_err(|source| BindFail::Unix {
        path: path.display().to_string(),
        source,
    })
}

pub async fn accept_conn(doors: &[Bound]) -> std::io::Result<Incoming> {
    let mut waits = Vec::new();
    for door in doors {
        match &door.listener {
            Listener::Tcp(listener) => {
                let meta = door.meta.clone();
                waits.push(
                    async move {
                        let (socket, peer) = listener.accept().await?;
                        crate::http::disable_nagle(&socket);
                        Ok(Incoming::Tcp { socket, peer, meta })
                    }
                    .boxed(),
                );
            }
            Listener::Udp(_) => {}
            #[cfg(unix)]
            Listener::Unix(listener) => {
                let meta = door.meta.clone();
                waits.push(
                    async move {
                        let (socket, _) = listener.accept().await?;
                        let peer = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
                        Ok(Incoming::Unix { socket, peer, meta })
                    }
                    .boxed(),
                );
            }
        }
    }
    if waits.is_empty() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "нет потока",
        ));
    }
    let (result, _, _) = futures_util::future::select_all(waits).await;
    result
}

pub async fn drive(incoming: Incoming, shutdown: CancellationToken, active: Arc<AtomicUsize>) {
    let _busy = Busy::enter(&active);
    match incoming {
        Incoming::Tcp { socket, peer, meta } => {
            drive_session(socket, peer, meta, shutdown, "tcp").await
        }
        #[cfg(unix)]
        Incoming::Unix { socket, peer, meta } => {
            drive_session(socket, peer, meta, shutdown, "unix").await
        }
    }
}

async fn drive_session<C>(
    client: C,
    peer: SocketAddr,
    meta: Meta,
    shutdown: CancellationToken,
    network: &'static str,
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
    let result =
        trace::in_context(context, drive_io(client, peer, meta, shutdown, recording)).await;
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

pub async fn run_udp(
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) {
    let mut span = trace::start_root("stream.udp.worker", 0);
    if span.is_recording() {
        span.set_bool("background", true);
        span.set_str("network", "udp");
        if let Ok(local) = socket.local_addr() {
            span.set_str("local.addr", local.to_string());
        }
    }
    let context = span.context();
    let result = trace::in_context(
        context,
        run_udp_worker(socket, meta, slots, shutdown, active),
    )
    .await;
    if span.is_recording() {
        span.set_i64("bytes_tx", saturating_i64(result.bytes_tx));
        span.set_i64("bytes_rx", saturating_i64(result.bytes_rx));
        span.set_i64("datagram.count", saturating_i64(result.datagrams));
    }
    apply_end(&mut span, result.end);
    span.finish_with(result.end.outcome);
}

async fn run_udp_worker(
    socket: Arc<UdpSocket>,
    meta: Meta,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    active: Arc<AtomicUsize>,
) -> UdpReport {
    let mut buf = vec![0u8; MAX_DATAGRAM];
    let mut bytes_tx = 0u64;
    let mut bytes_rx = 0u64;
    let mut datagrams = 0u64;
    loop {
        let received = tokio::select! {
            () = shutdown.cancelled() => {
                return UdpReport { end: End::complete(), bytes_tx, bytes_rx, datagrams }
            }
            result = socket.recv_from(&mut buf) => result,
        };
        let Ok((n, peer)) = received else {
            return UdpReport {
                end: End::error("io"),
                bytes_tx,
                bytes_rx,
                datagrams,
            };
        };
        if n >= buf.len() {
            continue;
        }
        let payload = buf[..n].to_vec();
        let permit = tokio::select! {
            () = shutdown.cancelled() => {
                return UdpReport { end: End::complete(), bytes_tx, bytes_rx, datagrams }
            }
            result = Arc::clone(&slots).acquire_owned() => result,
        };
        let Ok(_permit) = permit else {
            return UdpReport {
                end: End::aborted("cancel"),
                bytes_tx,
                bytes_rx,
                datagrams,
            };
        };
        let _busy = Busy::enter(&active);
        let (tx, rx) = forward_udp(&socket, peer, &payload, &meta, &shutdown).await;
        bytes_tx = bytes_tx.saturating_add(tx);
        bytes_rx = bytes_rx.saturating_add(rx);
        datagrams = datagrams.saturating_add(1);
    }
}

async fn drive_io<C>(
    mut client: C,
    peer: SocketAddr,
    meta: Meta,
    shutdown: CancellationToken,
    recording: bool,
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
        (Vec::new(), None)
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
    let mut connect_span = trace::start_child("stream.connect", SpanKind::Client);
    match open_upstream(&virt.pass, virt.connect_timeout, virt.next_upstream).await {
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

fn upstream_label(upstream: &Upstream) -> String {
    match upstream {
        Upstream::Tcp(stream) => stream
            .peer_addr()
            .map(|addr| addr.to_string())
            .unwrap_or_else(|_| "tcp".to_string()),
        #[cfg(unix)]
        Upstream::Unix(_) => "unix".to_string(),
    }
}

async fn forward_udp(
    socket: &UdpSocket,
    peer: SocketAddr,
    payload: &[u8],
    meta: &Meta,
    shutdown: &CancellationToken,
) -> (u64, u64) {
    if meta.seats.is_empty() || payload.len() >= MAX_DATAGRAM {
        return (0, 0);
    }
    let virt = select_seat(&meta.seats, None).virt.clone();
    let Some(_guard) = admit(&virt, peer.ip(), &HeaderMap::new()) else {
        return (0, 0);
    };
    let Some(upstream) = send_udp(&virt, payload).await else {
        return (0, 0);
    };
    let bytes_tx = payload.len() as u64;
    let mut reply = vec![0u8; MAX_DATAGRAM];
    let n = tokio::select! {
        () = shutdown.cancelled() => return (bytes_tx, 0),
        result = timeout(virt.session_timeout, upstream.recv(&mut reply)) => {
            match result {
                Ok(Ok(n)) if n < reply.len() => n,
                _ => return (bytes_tx, 0),
            }
        }
    };
    let delivered = socket.send_to(&reply[..n], peer).await.is_ok();
    (bytes_tx, if delivered { n as u64 } else { 0 })
}

fn protocol_wait(meta: &Meta) -> Duration {
    select_seat(&meta.seats, None).virt.protocol_timeout
}

fn select_seat<'a>(seats: &'a [Seat], sni: Option<&str>) -> &'a Seat {
    if let Some(name) = sni {
        let lowered = name.to_ascii_lowercase();
        if let Some(seat) = seats
            .iter()
            .find(|seat| seat.virt.names.iter().any(|item| item == &lowered))
        {
            return seat;
        }
    }
    seats.iter().find(|seat| seat.default).unwrap_or(&seats[0])
}

fn peer_trusted(access: &Access, peer: IpAddr) -> bool {
    access.real_ip.from.iter().any(|net| net.contains(peer))
}

fn admit(virt: &Virt, peer: IpAddr, headers: &HeaderMap) -> Option<access::SlotGuard> {
    let ip = access::client_ip(peer, &virt.access.real_ip, headers);
    if access::rules_allow(&virt.access.rules, ip) == Some(false) {
        return None;
    }
    access::acquire_conn(&virt.access, ip).ok()
}

async fn open_upstream(pass: &Pass, limit: Duration, next: bool) -> Result<Upstream, &'static str> {
    match pass {
        Pass::Direct(addr) => open_tcp(std::slice::from_ref(addr), limit, next)
            .await
            .map(Upstream::Tcp),
        Pass::Group(group) => open_tcp(&group.live_addrs(), limit, next)
            .await
            .map(Upstream::Tcp),
        Pass::Unix(path) => open_unix_pass(path, limit).await,
    }
}

#[cfg(unix)]
async fn open_unix_pass(path: &std::path::Path, limit: Duration) -> Result<Upstream, &'static str> {
    open_unix(path, limit).await.map(Upstream::Unix)
}

#[cfg(not(unix))]
async fn open_unix_pass(path: &std::path::Path, limit: Duration) -> Result<Upstream, &'static str> {
    let _ = (path, limit);
    Err("no_upstream")
}

async fn open_tcp(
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
async fn open_unix(
    path: &std::path::Path,
    limit: Duration,
) -> Result<tokio::net::UnixStream, &'static str> {
    match timeout(limit, tokio::net::UnixStream::connect(path)).await {
        Ok(Ok(stream)) => Ok(stream),
        Ok(Err(_)) => Err("connect"),
        Err(_) => Err("timeout"),
    }
}

async fn send_udp(virt: &Virt, payload: &[u8]) -> Option<UdpSocket> {
    let addrs = match &virt.pass {
        Pass::Direct(addr) => vec![*addr],
        Pass::Group(group) => group.live_addrs(),
        Pass::Unix(_) => return None,
    };
    if addrs.is_empty() {
        return None;
    }
    let count = if virt.next_upstream { addrs.len() } else { 1 };
    for addr in addrs.iter().take(count) {
        let socket = UdpSocket::bind(unspecified(*addr)).await.ok()?;
        if socket.connect(*addr).await.is_err() {
            continue;
        }
        if socket.send(payload).await.is_ok() {
            return Some(socket);
        }
    }
    None
}

fn unspecified(addr: SocketAddr) -> SocketAddr {
    match addr {
        SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
        SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)),
    }
}

async fn splice<C, U>(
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

async fn preread<C>(socket: &mut C, wait: Duration) -> std::io::Result<(Vec<u8>, Option<String>)>
where
    C: AsyncRead + Unpin,
{
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    let start = Instant::now();
    loop {
        match look(&buf) {
            Look::Found(name) => return Ok((buf, name)),
            Look::More if buf.len() >= MAX_PREREAD => return Ok((buf, None)),
            Look::More => {}
        }
        let left = wait.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Ok((buf, None));
        }
        let room = (MAX_PREREAD - buf.len()).min(tmp.len());
        let n = match timeout(left, socket.read(&mut tmp[..room])).await {
            Ok(Ok(0)) | Err(_) => return Ok((buf, None)),
            Ok(Err(err)) => return Err(err),
            Ok(Ok(n)) => n,
        };
        buf.extend_from_slice(&tmp[..n]);
    }
}

#[derive(Debug)]
enum Look {
    More,
    Found(Option<String>),
}

fn look(buf: &[u8]) -> Look {
    if buf.is_empty() {
        return Look::More;
    }
    if buf[0] != 0x16 {
        return Look::Found(None);
    }
    if buf.len() < 5 {
        return Look::More;
    }
    let record = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    if record > MAX_PREREAD || buf.len() < 5 + record {
        if record > MAX_PREREAD {
            return Look::Found(None);
        }
        return Look::More;
    }
    Look::Found(sni_in(&buf[5..5 + record]))
}

fn sni_in(fragment: &[u8]) -> Option<String> {
    if fragment.first().copied() != Some(1) || fragment.len() < 4 {
        return None;
    }
    let hello_len = (usize::from(fragment[1]) << 16)
        | (usize::from(fragment[2]) << 8)
        | usize::from(fragment[3]);
    let hello = fragment.get(4..4 + hello_len)?;
    let mut index = 2 + 32;
    let sid = *hello.get(index)? as usize;
    index = index.checked_add(1 + sid)?;
    let cipher_len = u16::from_be_bytes([*hello.get(index)?, *hello.get(index + 1)?]) as usize;
    index = index.checked_add(2 + cipher_len)?;
    let comp_len = *hello.get(index)? as usize;
    index = index.checked_add(1 + comp_len)?;
    if index >= hello.len() {
        return None;
    }
    let ext_len = u16::from_be_bytes([*hello.get(index)?, *hello.get(index + 1)?]) as usize;
    index = index.checked_add(2)?;
    let ext_end = index.checked_add(ext_len)?;
    if ext_end > hello.len() {
        return None;
    }
    while index + 4 <= ext_end {
        let kind = u16::from_be_bytes([hello[index], hello[index + 1]]);
        let len = u16::from_be_bytes([hello[index + 2], hello[index + 3]]) as usize;
        index += 4;
        let data = hello.get(index..index + len)?;
        if kind == 0 {
            return host_name(data);
        }
        index += len;
    }
    None
}

fn host_name(data: &[u8]) -> Option<String> {
    let list = u16::from_be_bytes([*data.first()?, *data.get(1)?]) as usize;
    let body = data.get(2..2 + list)?;
    if body.first().copied() != Some(0) || body.len() < 3 {
        return None;
    }
    let len = u16::from_be_bytes([body[1], body[2]]) as usize;
    let host = body.get(3..3 + len)?;
    let text = std::str::from_utf8(host).ok()?;
    if text.is_empty() || text.len() > 255 {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

async fn read_proxy<C>(socket: &mut C, wait: Duration) -> Result<Option<IpAddr>, ()>
where
    C: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(PROXY_LIMIT);
    let mut one = [0u8; 1];
    let start = Instant::now();
    loop {
        if buf.len() >= PROXY_LIMIT {
            return Err(());
        }
        if buf.len() == 1 && buf[0] != b'P' {
            return Err(());
        }
        let left = wait.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(());
        }
        let n = timeout(left, socket.read(&mut one))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.push(one[0]);
        if buf.ends_with(b"\r\n") {
            return parse_v1(&buf);
        }
    }
}

fn parse_v1(buf: &[u8]) -> Result<Option<IpAddr>, ()> {
    let text = std::str::from_utf8(buf).map_err(|_| ())?;
    let line = text.trim_end_matches(['\r', '\n']);
    let mut parts = line.split(' ');
    if parts.next() != Some("PROXY") {
        return Err(());
    }
    match parts.next() {
        Some("UNKNOWN") => Ok(None),
        Some(kind @ ("TCP4" | "TCP6")) => {
            let src = parts.next().ok_or(())?;
            let dst = parts.next().ok_or(())?;
            let _sport: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
            let _dport: u16 = parts.next().ok_or(())?.parse().map_err(|_| ())?;
            if parts.next().is_some() {
                return Err(());
            }
            let ip: IpAddr = src.parse().map_err(|_| ())?;
            let _dst_ip: IpAddr = dst.parse().map_err(|_| ())?;
            let v4 = matches!(ip, IpAddr::V4(_));
            if (kind == "TCP4") != v4 {
                return Err(());
            }
            Ok(Some(ip))
        }
        _ => Err(()),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream, UdpSocket};
    use tokio::time::timeout;
    use tokio_util::sync::CancellationToken;

    struct Echo {
        addr: SocketAddr,
        hits: Arc<AtomicU32>,
        bytes: Arc<Mutex<Vec<u8>>>,
        stop: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Echo {
        async fn tcp(echo: bool) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            Self::spawn(addr, echo, listener)
        }

        fn spawn(addr: SocketAddr, echo: bool, listener: TcpListener) -> Self {
            let hits = Arc::new(AtomicU32::new(0));
            let bytes = Arc::new(Mutex::new(Vec::new()));
            let stop = CancellationToken::new();
            let stop_task = stop.clone();
            let hits_task = Arc::clone(&hits);
            let bytes_task = Arc::clone(&bytes);
            let task = tokio::spawn(async move {
                loop {
                    let accepted = tokio::select! {
                        () = stop_task.cancelled() => break,
                        result = listener.accept() => result,
                    };
                    let Ok((mut socket, _)) = accepted else {
                        break;
                    };
                    hits_task.fetch_add(1, Ordering::SeqCst);
                    if !echo {
                        continue;
                    }
                    let bytes_task = Arc::clone(&bytes_task);
                    tokio::spawn(async move {
                        let mut buf = [0u8; 4096];
                        loop {
                            match timeout(Duration::from_secs(2), socket.read(&mut buf)).await {
                                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                                Ok(Ok(n)) => {
                                    bytes_task
                                        .lock()
                                        .unwrap_or_else(|err| err.into_inner())
                                        .extend_from_slice(&buf[..n]);
                                    if socket.write_all(&buf[..n]).await.is_err() {
                                        break;
                                    }
                                }
                            }
                        }
                    });
                }
            });
            Self {
                addr,
                hits,
                bytes,
                stop,
                task,
            }
        }

        async fn udp() -> Self {
            let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = socket.local_addr().unwrap();
            let hits = Arc::new(AtomicU32::new(0));
            let bytes = Arc::new(Mutex::new(Vec::new()));
            let stop = CancellationToken::new();
            let stop_task = stop.clone();
            let hits_task = Arc::clone(&hits);
            let bytes_task = Arc::clone(&bytes);
            let task = tokio::spawn(async move {
                let mut buf = [0u8; 2048];
                loop {
                    let received = tokio::select! {
                        () = stop_task.cancelled() => break,
                        result = socket.recv_from(&mut buf) => result,
                    };
                    let Ok((n, peer)) = received else {
                        break;
                    };
                    hits_task.fetch_add(1, Ordering::SeqCst);
                    bytes_task
                        .lock()
                        .unwrap_or_else(|err| err.into_inner())
                        .extend_from_slice(&buf[..n]);
                    let _ = socket.send_to(&buf[..n], peer).await;
                }
            });
            Self {
                addr,
                hits,
                bytes,
                stop,
                task,
            }
        }

        fn captured(&self) -> Vec<u8> {
            self.bytes
                .lock()
                .unwrap_or_else(|err| err.into_inner())
                .clone()
        }

        async fn shutdown(self) {
            self.stop.cancel();
            let _ = self.task.await;
        }
    }

    struct Running {
        addr: SocketAddr,
        shutdown: CancellationToken,
        task: tokio::task::JoinHandle<()>,
    }

    impl Running {
        async fn boot(text: &str) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("nginx.conf");
            std::fs::write(&path, text).unwrap();
            let config = crate::config::load(&path).unwrap();
            let server = crate::server::Server::bind(config).await.unwrap();
            let addr = server.local_addr();
            let shutdown = CancellationToken::new();
            let token = shutdown.clone();
            let task = tokio::spawn(async move {
                server.serve(token).await.unwrap();
            });
            Self {
                addr,
                shutdown,
                task,
            }
        }

        async fn stop(self) {
            self.shutdown.cancel();
            self.task.await.unwrap();
        }
    }

    fn stream_conf(body: &str) -> String {
        format!("events {{ worker_connections 64; }}\nstream {{\n{body}\n}}\n")
    }

    fn load_err(text: &str) -> String {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        match crate::config::load(&path) {
            Err(err) => err.to_string(),
            Ok(_) => String::new(),
        }
    }

    fn client_hello(host: &str) -> Vec<u8> {
        let name = host.as_bytes();
        let list_len = 3 + name.len();
        let ext_len = 2 + list_len;
        let extensions = 4 + ext_len;
        let mut hello = Vec::new();
        hello.extend_from_slice(&[0x03, 0x03]);
        hello.extend_from_slice(&[0x11; 32]);
        hello.push(0);
        hello.extend_from_slice(&[0x00, 0x02, 0x00, 0x2f]);
        hello.extend_from_slice(&[0x01, 0x00]);
        hello.extend_from_slice(&(extensions as u16).to_be_bytes());
        hello.extend_from_slice(&[0x00, 0x00]);
        hello.extend_from_slice(&(ext_len as u16).to_be_bytes());
        hello.extend_from_slice(&(list_len as u16).to_be_bytes());
        hello.push(0);
        hello.extend_from_slice(&(name.len() as u16).to_be_bytes());
        hello.extend_from_slice(name);
        let mut handshake = Vec::new();
        handshake.push(0x01);
        let len = hello.len();
        handshake.push((len >> 16) as u8);
        handshake.push((len >> 8) as u8);
        handshake.push(len as u8);
        handshake.extend_from_slice(&hello);
        let mut record = Vec::new();
        record.push(0x16);
        record.extend_from_slice(&[0x03, 0x01]);
        record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
        record.extend_from_slice(&handshake);
        record
    }

    async fn wait_bytes(echo: &Echo) -> Vec<u8> {
        let start = Instant::now();
        loop {
            let got = echo.captured();
            if !got.is_empty() || start.elapsed() > Duration::from_secs(3) {
                return got;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    #[test]
    fn client_hello_sni_matches_builder() {
        let bytes = client_hello("App.Example");
        match look(&bytes) {
            Look::Found(Some(name)) => assert_eq!(name, "app.example"),
            other => panic!("sni не прочитан: {other:?}"),
        }
    }

    #[tokio::test]
    async fn tcp_bytes_come_back_from_one_upstream() {
        let echo = Echo::tcp(true).await;
        let decoy = Echo::tcp(true).await;
        let text = stream_conf(&format!(
            "upstream backend {{ server {}; server {}; }}\nserver {{\nlisten 127.0.0.1:0;\nproxy_pass backend;\n}}\n",
            echo.addr, decoy.addr
        ));
        let running = Running::boot(&text).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let payload = b"only-this-upstream";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(3), client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        assert!(echo.hits.load(Ordering::SeqCst) >= 1);
        assert_eq!(decoy.hits.load(Ordering::SeqCst), 0);
        running.stop().await;
        echo.shutdown().await;
        decoy.shutdown().await;
    }

    #[tokio::test]
    async fn udp_datagram_comes_back() {
        let echo = Echo::udp().await;
        let text = stream_conf(&format!(
            "server {{\nlisten 127.0.0.1:0 udp;\nproxy_pass {};\n}}\n",
            echo.addr
        ));
        let running = Running::boot(&text).await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let payload = b"one-udp";
        socket.send_to(payload, running.addr).await.unwrap();
        let mut buf = [0u8; 64];
        let (n, _) = timeout(Duration::from_secs(3), socket.recv_from(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..n], payload);
        assert_eq!(echo.hits.load(Ordering::SeqCst), 1);
        running.stop().await;
        echo.shutdown().await;
    }

    #[tokio::test]
    async fn accept_then_close_ends_client() {
        let upstream = Echo::tcp(false).await;
        let text = stream_conf(&format!(
            "server {{\nlisten 127.0.0.1:0;\nproxy_connect_timeout 2s;\nproxy_pass {};\n}}\n",
            upstream.addr
        ));
        let running = Running::boot(&text).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let write = client.write_all(b"ping").await;
        let mut buf = [0u8; 32];
        let read = timeout(Duration::from_secs(3), client.read(&mut buf)).await;
        let ended = write.is_err() || matches!(read, Ok(Ok(0)) | Ok(Err(_)));
        assert!(ended, "сессия не закрылась: write={write:?} read={read:?}");
        if let Ok(Ok(n)) = read {
            let text = String::from_utf8_lossy(&buf[..n]);
            assert!(!text.starts_with("HTTP"), "{text}");
        }
        running.stop().await;
        upstream.shutdown().await;
    }

    #[tokio::test]
    async fn ssl_preread_selects_server_name() {
        let named = Echo::tcp(true).await;
        let fallback = Echo::tcp(true).await;
        let text = stream_conf(&format!(
            "server {{\nlisten 127.0.0.1:0 default_server;\nssl_preread on;\nproxy_pass {};\n}}\nserver {{\nlisten 127.0.0.1:0;\nssl_preread on;\nserver_name app.example;\nproxy_pass {};\n}}\n",
            fallback.addr, named.addr
        ));
        let running = Running::boot(&text).await;
        let hello = client_hello("app.example");
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        client.write_all(&hello).await.unwrap();
        client.shutdown().await.unwrap();
        let got = wait_bytes(&named).await;
        assert_eq!(got, hello);
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(fallback.hits.load(Ordering::SeqCst), 0);
        running.stop().await;
        named.shutdown().await;
        fallback.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_v1_from_trusted_peer_changes_allow() {
        let echo = Echo::tcp(true).await;
        let text = stream_conf(&format!(
            "server {{\nlisten 127.0.0.1:0 proxy_protocol;\nset_real_ip_from 127.0.0.1;\nallow 203.0.113.5;\ndeny all;\nproxy_pass {};\n}}\n",
            echo.addr
        ));
        let running = Running::boot(&text).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let payload = b"trusted-byte";
        let mut wire = b"PROXY TCP4 203.0.113.5 127.0.0.1 40000 80\r\n".to_vec();
        wire.extend_from_slice(payload);
        client.write_all(&wire).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(3), client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        let seen = wait_bytes(&echo).await;
        assert_eq!(seen, payload);
        running.stop().await;
        echo.shutdown().await;
    }

    #[tokio::test]
    async fn proxy_v1_from_untrusted_peer_closes() {
        let echo = Echo::tcp(true).await;
        let text = stream_conf(&format!(
            "server {{\nlisten 127.0.0.1:0 proxy_protocol;\nset_real_ip_from 198.51.100.1;\nallow 203.0.113.5;\ndeny all;\nproxy_protocol_timeout 2s;\nproxy_pass {};\n}}\n",
            echo.addr
        ));
        let running = Running::boot(&text).await;
        let mut client = TcpStream::connect(running.addr).await.unwrap();
        let mut wire = b"PROXY TCP4 203.0.113.5 127.0.0.1 40000 80\r\n".to_vec();
        wire.extend_from_slice(b"trusted-byte");
        let _ = client.write_all(&wire).await;
        let mut buf = [0u8; 32];
        let read = timeout(Duration::from_secs(2), client.read(&mut buf)).await;
        assert!(
            matches!(read, Ok(Ok(0)) | Ok(Err(_))),
            "сессия не закрылась: {read:?}"
        );
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(echo.hits.load(Ordering::SeqCst), 0);
        running.stop().await;
        echo.shutdown().await;
    }

    #[test]
    fn unix_paths_load() {
        let err = load_err(&stream_conf(
            "server { listen unix:/tmp/nginr-in.sock; proxy_pass unix:/tmp/nginr-up.sock; }\n",
        ));
        assert!(err.is_empty(), "{err}");
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn unix_listen_and_proxy_pass_forward_bytes() {
        let dir = tempfile::tempdir().unwrap();
        let up_path = dir.path().join("up.sock");
        let in_path = dir.path().join("in.sock");
        let listener = tokio::net::UnixListener::bind(&up_path).unwrap();
        let hits = Arc::new(AtomicU32::new(0));
        let seen = Arc::clone(&hits);
        let stop = CancellationToken::new();
        let stop_task = stop.clone();
        let echo = tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    () = stop_task.cancelled() => break,
                    result = listener.accept() => result,
                };
                let Ok((mut socket, _)) = accepted else {
                    break;
                };
                seen.fetch_add(1, Ordering::SeqCst);
                let mut buf = [0u8; 256];
                let Ok(n) = socket.read(&mut buf).await else {
                    continue;
                };
                let _ = socket.write_all(&buf[..n]).await;
            }
        });
        let text = stream_conf(&format!(
            "server {{ listen unix:{}; proxy_pass unix:{}; }}\n",
            in_path.display(),
            up_path.display()
        ));
        let running = Running::boot(&text).await;
        let mut client = tokio::net::UnixStream::connect(&in_path).await.unwrap();
        let payload = b"unix-bytes";
        client.write_all(payload).await.unwrap();
        let mut got = vec![0u8; payload.len()];
        timeout(Duration::from_secs(3), client.read_exact(&mut got))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(got, payload);
        assert!(hits.load(Ordering::SeqCst) >= 1);
        running.stop().await;
        stop.cancel();
        let _ = echo.await;
    }

    #[test]
    fn unready_directive_fails_load() {
        let err = load_err(&stream_conf(
            "server { listen 127.0.0.1:9; proxy_ssl on; proxy_pass 127.0.0.1:9; }\n",
        ));
        assert!(err.contains("proxy_ssl"), "{err}");
        assert!(err.contains("ещё не принимается"), "{err}");
    }

    #[test]
    fn buffer_directive_is_unknown() {
        let err = load_err(&stream_conf(
            "server { listen 127.0.0.1:9; proxy_buffer_size 4k; proxy_pass 127.0.0.1:9; }\n",
        ));
        assert!(err.contains("неизвестная директива"), "{err}");
        assert!(err.contains("proxy_buffer_size"), "{err}");
    }

    #[test]
    fn variable_in_proxy_pass_fails() {
        let err = load_err(&stream_conf(
            "server { listen 127.0.0.1:9; proxy_pass 127.0.0.1:$port; }\n",
        ));
        assert!(
            err.contains("переменные в proxy_pass ещё не принимается"),
            "{err}"
        );
    }

    #[test]
    fn stream_upstream_does_not_see_http_upstream() {
        let err = load_err(
            "events {}\nhttp { upstream shared { server 127.0.0.1:9; } server { listen 127.0.0.1:9; location / { proxy_pass http://127.0.0.1:9; } } }\nstream { server { listen 127.0.0.1:9; proxy_pass shared; } }\n",
        );
        assert!(err.contains("нет upstream shared"), "{err}");
    }
    #[tokio::test]
    async fn trace_stream_session_children_are_safe() {
        let echo = Echo::tcp(true).await;
        let text = stream_conf(&format!(
            "server {{ listen 127.0.0.1:0; proxy_pass {}; }}",
            echo.addr
        ));
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginx.conf");
        std::fs::write(&path, text).unwrap();
        let config = crate::config::load(&path).unwrap();
        let spec = config.stream.specs.into_iter().next().unwrap();
        let meta = Meta {
            proxy_protocol: spec.proxy_protocol,
            preread: spec.preread,
            seats: Arc::new(spec.seats),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let payload = b"password=STREAM-CANARY-TOKEN\r\n".to_vec();
        let sent = payload.clone();
        let client = tokio::spawn(async move {
            let mut socket = TcpStream::connect(addr).await.unwrap();
            socket.write_all(&sent).await.unwrap();
            let mut got = vec![0u8; sent.len()];
            socket.read_exact(&mut got).await.unwrap();
            assert_eq!(got, sent);
        });
        let (socket, peer) = listener.accept().await.unwrap();
        let incoming = Incoming::Tcp { socket, peer, meta };
        let shutdown = CancellationToken::new();
        let active = Arc::new(AtomicUsize::new(0));
        let (mut root, capture) =
            crate::trace::build_test_root("stream.session", 0, None, true, 0, 64);
        root.set_bool("background", true);
        root.set_str("network", "tcp");
        let root_span_id = root.context().span_id;
        let context = root.context();
        trace::in_context(context, async {
            drive(incoming, shutdown, active).await;
        })
        .await;
        root.finish_with("complete");
        timeout(Duration::from_secs(2), client)
            .await
            .unwrap()
            .unwrap();
        let echo_addr = echo.addr.to_string();
        echo.shutdown().await;
        let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
        let spans = &batches[0].spans;
        let connect = spans
            .iter()
            .find(|span| span.name == "stream.connect")
            .expect("нет stream.connect");
        assert_eq!(connect.parent_span_id, Some(root_span_id));
        assert_eq!(connect.outcome, "complete");
        assert!(connect.attributes.iter().any(|attribute| {
            attribute.key == "upstream"
                && attribute.value == crate::trace::AttributeValue::Str(echo_addr.clone())
        }));
        for span in spans {
            for attribute in &span.attributes {
                let rendered = format!("{:?}", attribute.value);
                assert!(!rendered.contains("STREAM-CANARY"), "{attribute:?}");
                assert!(!rendered.contains("password"), "{attribute:?}");
            }
        }
    }

    #[tokio::test]
    async fn trace_splice_counts_bytes_without_payload_attrs() {
        let (client, mut client_peer) = tokio::io::duplex(256);
        let (upstream, mut upstream_peer) = tokio::io::duplex(256);
        let payload = b"password=SPLICE-CANARY-TOKEN".to_vec();
        let stop = CancellationToken::new();
        let (mut root, capture) =
            crate::trace::build_test_root("stream.session", 0, None, true, 0, 64);
        let context = root.context();
        let result = trace::in_context(context, async {
            let (report, _, _) = tokio::join!(
                splice(
                    client,
                    Vec::new(),
                    upstream,
                    Duration::from_secs(2),
                    &stop,
                    true
                ),
                async {
                    client_peer.write_all(&payload).await.unwrap();
                    let mut got = vec![0u8; payload.len()];
                    client_peer.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, payload);
                    client_peer.shutdown().await.unwrap();
                },
                async {
                    let mut got = vec![0u8; payload.len()];
                    upstream_peer.read_exact(&mut got).await.unwrap();
                    assert_eq!(got, payload);
                    upstream_peer.write_all(&got).await.unwrap();
                    upstream_peer.shutdown().await.unwrap();
                }
            );
            report
        })
        .await;
        assert_eq!(result.end.outcome, "complete");
        assert_eq!(result.bytes_tx, payload.len() as u64);
        assert_eq!(result.bytes_rx, payload.len() as u64);
        root.set_i64("bytes_tx", result.bytes_tx as i64);
        root.set_i64("bytes_rx", result.bytes_rx as i64);
        root.finish_with(result.end.outcome);
        let batches = capture.lock().unwrap_or_else(|err| err.into_inner());
        let spans = &batches[0].spans;
        assert!(spans.iter().any(|span| {
            span.name == "stream.session"
                && span.attributes.iter().any(|attribute| {
                    attribute.key == "bytes_tx"
                        && attribute.value
                            == crate::trace::AttributeValue::Int(payload.len() as i64)
                })
        }));
        for span in spans {
            for attribute in &span.attributes {
                assert!(!format!("{:?}", attribute.value).contains("SPLICE-CANARY"));
            }
        }
    }
}
