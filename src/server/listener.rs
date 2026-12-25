use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use futures_util::future::FutureExt;
use tokio::net::{TcpListener, TcpStream};

use crate::config::{Http2, Http3, KeepAlive, Site, TlsSetup};

use super::quic::{quic_endpoint, quic_server_config};
use super::ServeError;

#[derive(Clone)]
pub(super) struct Door {
    pub(super) listen: SocketAddr,
    pub(super) listener: Arc<TcpListener>,
    /// Дополнительные listen-сокеты того же адреса при `worker_processes` > 1.
    pub(super) extra_listeners: Vec<Arc<TcpListener>>,
    pub(super) local_addr: SocketAddr,
    pub(super) tls: Option<TlsSetup>,
    pub(super) sites: Arc<[Site]>,
    pub(super) http2: Http2,
    pub(super) proxy_protocol: bool,
    pub(super) quic: Option<QuicDoor>,
    pub(super) alt_svc: Option<hyper::header::HeaderValue>,
    /// Новый QUIC-профиль применяется только после успешного commit reload.
    pub(super) pending_quic: Option<quinn::ServerConfig>,
    pub(super) so_keepalive: Option<KeepAlive>,
}

#[derive(Clone, Copy)]
pub(super) struct ListenBind {
    pub(super) backlog: Option<u32>,
    pub(super) ipv6only: Option<bool>,
    pub(super) reuseport: bool,
    pub(super) rcvbuf: Option<usize>,
    pub(super) sndbuf: Option<usize>,
    pub(super) so_keepalive: Option<KeepAlive>,
    /// Сколько listen-сокетов открыть на этот адрес. 1 — обычный bind.
    pub(super) copies: usize,
}

impl Default for ListenBind {
    fn default() -> Self {
        Self {
            backlog: None,
            ipv6only: None,
            reuseport: false,
            rcvbuf: None,
            sndbuf: None,
            so_keepalive: None,
            copies: 1,
        }
    }
}

#[derive(Clone)]
pub(super) struct QuicDoor {
    pub(super) endpoint: quinn::Endpoint,
    pub(super) handshake_timeout: Duration,
}

pub(super) enum Accepted {
    Quic(Box<Result<(usize, quinn::Incoming, Duration), std::io::Error>>),
    Stream(Box<std::io::Result<(usize, crate::stream::Incoming)>>),
    Mail(Box<std::io::Result<(usize, crate::mail::Incoming)>>),
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn bind_door(
    addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
    bind: ListenBind,
) -> Result<Door, ServeError> {
    bind_door_reusing(
        addr,
        tls,
        sites,
        http2,
        http3,
        proxy_protocol,
        bind,
        None,
        &[],
    )
    .await
}

async fn bind_extra_listeners(
    addr: SocketAddr,
    local_addr: SocketAddr,
    bind: ListenBind,
) -> Result<Vec<Arc<TcpListener>>, ServeError> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut extra_listeners = Vec::new();
    #[cfg(unix)]
    if bind.copies > 1 {
        let extra_addr = SocketAddr::new(addr.ip(), local_addr.port());
        let mut extra_bind = bind;
        extra_bind.copies = 1;
        extra_bind.reuseport = true;
        for _ in 1..bind.copies {
            let extra = bind_tcp(extra_addr, extra_bind)
                .await
                .map_err(|source| ServeError::Bind { addr, source })?;
            extra_listeners.push(Arc::new(extra));
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (addr, local_addr, bind);
    }
    Ok(extra_listeners)
}

async fn bind_tcp(addr: SocketAddr, bind: ListenBind) -> io::Result<TcpListener> {
    if bind.backlog.is_none()
        && bind.ipv6only.is_none()
        && !bind.reuseport
        && bind.rcvbuf.is_none()
        && bind.sndbuf.is_none()
        && bind.copies <= 1
    {
        return TcpListener::bind(addr).await;
    }
    let domain = if addr.is_ipv4() {
        socket2::Domain::IPV4
    } else {
        socket2::Domain::IPV6
    };
    let socket = socket2::Socket::new(domain, socket2::Type::STREAM, Some(socket2::Protocol::TCP))?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    #[cfg(unix)]
    if bind.reuseport {
        socket.set_reuse_port(true)?;
    }
    if let Some(size) = bind.rcvbuf {
        socket.set_recv_buffer_size(size)?;
    }
    if let Some(size) = bind.sndbuf {
        socket.set_send_buffer_size(size)?;
    }
    if addr.is_ipv6() {
        if let Some(only) = bind.ipv6only {
            socket.set_only_v6(only)?;
        }
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    // backlog=None при заданном ipv6only: listen с тем же значением, что tokio (1024).
    let listen_backlog = bind.backlog.map(|n| n as i32).unwrap_or(1024);
    socket.listen(listen_backlog)?;
    let std_listener: std::net::TcpListener = socket.into();
    TcpListener::from_std(std_listener)
}

pub(super) fn apply_keepalive(socket: &TcpStream, spec: Option<KeepAlive>) {
    let Some(spec) = spec else {
        return;
    };
    let sock = socket2::SockRef::from(socket);
    match spec {
        KeepAlive::Off => {
            let _ = sock.set_keepalive(false);
        }
        KeepAlive::On => {
            let _ = sock.set_keepalive(true);
        }
        KeepAlive::Timed {
            idle,
            interval,
            count,
        } => {
            let _ = sock.set_keepalive(true);
            let mut keepalive = socket2::TcpKeepalive::new();
            if let Some(idle) = idle {
                keepalive = keepalive.with_time(Duration::from_secs(u64::from(idle)));
            }
            if let Some(interval) = interval {
                keepalive = keepalive.with_interval(Duration::from_secs(u64::from(interval)));
            }
            #[cfg(any(unix, target_os = "windows"))]
            if let Some(count) = count {
                keepalive = keepalive.with_retries(count);
            }
            let _ = sock.set_tcp_keepalive(&keepalive);
        }
    }
}

fn take_retired_quic(
    retired_quic: &[quinn::Endpoint],
    local_addr: SocketAddr,
) -> Option<&quinn::Endpoint> {
    retired_quic.iter().find(|endpoint| {
        endpoint
            .local_addr()
            .ok()
            .is_some_and(|bound| bound == local_addr)
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn bind_door_reusing(
    addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
    bind: ListenBind,
    reuse: Option<&Door>,
    retired_quic: &[quinn::Endpoint],
) -> Result<Door, ServeError> {
    if let Some(old) = reuse {
        return reopen_door(
            old,
            addr,
            tls,
            sites,
            http2,
            http3,
            proxy_protocol,
            bind.so_keepalive,
            retired_quic,
        )
        .await;
    }
    // Порт 0 выбирает система. На Windows выбранный порт иногда запрещён для
    // UDP, хотя TCP уже открылся: HTTP/3 тогда берёт другую пару сокетов.
    // Hyper-V резервирует непрерывные UDP-диапазоны в сотни портов, поэтому
    // повтор порта 0 должен пережить такой блок.
    if addr.port() != 0 {
        let mut last = None;
        for _ in 0..8 {
            match bind_door_once(
                addr,
                tls.clone(),
                sites.clone(),
                http2.clone(),
                http3.clone(),
                proxy_protocol,
                bind,
                retired_quic,
            )
            .await
            {
                Ok(door) => return Ok(door),
                Err(ServeError::Bind { addr, source }) if source.kind() == ErrorKind::AddrInUse => {
                    last = Some(ServeError::Bind { addr, source });
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
                Err(error) => return Err(error),
            }
        }
        return Err(last.expect("повтор bind оставил ошибку"));
    }
    let mut last = None;
    for _ in 0..1024 {
        match bind_door_once(
            addr,
            tls.clone(),
            sites.clone(),
            http2.clone(),
            http3.clone(),
            proxy_protocol,
            bind,
            retired_quic,
        )
        .await
        {
            Ok(door) => return Ok(door),
            Err(ServeError::Bind { addr, source })
                if matches!(
                    source.kind(),
                    ErrorKind::PermissionDenied | ErrorKind::AddrInUse
                ) =>
            {
                last = Some(ServeError::Bind { addr, source });
            }
            Err(error) => return Err(error),
        }
    }
    Err(last.expect("повтор bind оставил ошибку"))
}

#[allow(clippy::too_many_arguments)]
async fn bind_door_once(
    addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
    bind: ListenBind,
    retired_quic: &[quinn::Endpoint],
) -> Result<Door, ServeError> {
    let mut bind = bind;
    if bind.copies == 0 {
        bind.copies = 1;
    }
    #[cfg(unix)]
    if bind.copies > 1 {
        bind.reuseport = true;
    }
    let listener = bind_tcp(addr, bind)
        .await
        .map_err(|source| ServeError::Bind { addr, source })?;
    let local_addr = listener
        .local_addr()
        .map_err(|source| ServeError::Bind { addr, source })?;
    let extra_listeners = bind_extra_listeners(addr, local_addr, bind).await?;
    tracing::info!(%local_addr, "слушаю");
    finish_door(
        addr,
        Arc::new(listener),
        extra_listeners,
        local_addr,
        tls,
        sites,
        http2,
        http3,
        proxy_protocol,
        None,
        take_retired_quic(retired_quic, local_addr),
        bind.so_keepalive,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn reopen_door(
    old: &Door,
    addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
    so_keepalive: Option<KeepAlive>,
    retired_quic: &[quinn::Endpoint],
) -> Result<Door, ServeError> {
    let retired = if old.quic.is_none() {
        retired_quic.iter().find(|endpoint| {
            endpoint
                .local_addr()
                .ok()
                .is_some_and(|bound| bound == old.local_addr)
        })
    } else {
        None
    };
    finish_door(
        addr,
        Arc::clone(&old.listener),
        old.extra_listeners.clone(),
        old.local_addr,
        tls,
        sites,
        http2,
        http3,
        proxy_protocol,
        old.quic.as_ref(),
        retired,
        so_keepalive,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn finish_door(
    listen: SocketAddr,
    listener: Arc<TcpListener>,
    extra_listeners: Vec<Arc<TcpListener>>,
    local_addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
    reuse_quic: Option<&QuicDoor>,
    retired_quic: Option<&quinn::Endpoint>,
    so_keepalive: Option<KeepAlive>,
) -> Result<Door, ServeError> {
    let (quic, alt_svc, pending_quic) = if http3.on {
        let tls = tls.clone().ok_or_else(|| ServeError::Bind {
            addr: local_addr,
            source: io::Error::new(ErrorKind::InvalidInput, "quic без сертификата"),
        })?;
        let (endpoint, pending_quic) = if let Some(old) = reuse_quic {
            (
                old.endpoint.clone(),
                Some(quic_server_config(local_addr, &tls, &http3)?),
            )
        } else if let Some(retired) = retired_quic {
            (
                retired.clone(),
                Some(quic_server_config(local_addr, &tls, &http3)?),
            )
        } else {
            (quic_endpoint(local_addr, &tls, &http3).await?, None)
        };
        let alt = hyper::header::HeaderValue::from_str(&format!("h3=\":{}\"", local_addr.port()))
            .map_err(|_| ServeError::Bind {
            addr: local_addr,
            source: io::Error::new(ErrorKind::InvalidInput, "alt-svc"),
        })?;
        (
            Some(QuicDoor {
                endpoint,
                handshake_timeout: http3.handshake_timeout,
            }),
            Some(alt),
            pending_quic,
        )
    } else {
        (None, None, None)
    };
    Ok(Door {
        listen,
        listener,
        extra_listeners,
        local_addr,
        tls,
        sites: Arc::from(sites),
        http2,
        proxy_protocol,
        quic,
        alt_svc,
        pending_quic,
        so_keepalive,
    })
}

pub(super) fn door_listener(door: &Door, worker: usize) -> &TcpListener {
    if door.extra_listeners.is_empty() {
        return door.listener.as_ref();
    }
    let slot = worker % (1 + door.extra_listeners.len());
    if slot == 0 {
        door.listener.as_ref()
    } else {
        door.extra_listeners[slot - 1].as_ref()
    }
}

pub(super) async fn close_idle_retired_quic(endpoints: &mut Vec<quinn::Endpoint>) {
    let mut kept = Vec::new();
    for endpoint in endpoints.drain(..) {
        if endpoint.open_connections() == 0 {
            endpoint.close(quinn::VarInt::from_u32(0), b"");
            endpoint.wait_idle().await;
        } else {
            kept.push(endpoint);
        }
    }
    *endpoints = kept;
}

pub(super) fn apply_pending_quic(doors: &mut [Door]) {
    for door in doors {
        if let (Some(quic), Some(config)) = (door.quic.as_ref(), door.pending_quic.take()) {
            quic.endpoint.set_server_config(Some(config));
        }
    }
}

pub(super) fn retire_quic(old: &[Door], next: &[Door]) -> Vec<quinn::Endpoint> {
    let mut retired = Vec::new();
    for door in old {
        let Some(quic) = &door.quic else {
            continue;
        };
        let kept = next.iter().any(|candidate| {
            candidate.quic.as_ref().is_some_and(|next| {
                next.endpoint.local_addr().ok() == quic.endpoint.local_addr().ok()
            })
        });
        if !kept {
            quic.endpoint.set_server_config(None);
            retired.push(quic.endpoint.clone());
        }
    }
    retired
}

pub(super) async fn accept_quic(
    ends: &[(usize, &quinn::Endpoint, Duration)],
) -> Result<(usize, quinn::Incoming, Duration), std::io::Error> {
    let mut waits = Vec::with_capacity(ends.len());
    for (index, endpoint, handshake_timeout) in ends {
        let index = *index;
        let handshake_timeout = *handshake_timeout;
        waits.push(
            async move {
                let incoming = endpoint.accept().await;
                (index, incoming, handshake_timeout)
            }
            .boxed(),
        );
    }
    let ((index, incoming, handshake_timeout), _, _) =
        futures_util::future::select_all(waits).await;
    let incoming = incoming
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotConnected, "quic закрыт"))?;
    Ok((index, incoming, handshake_timeout))
}

pub(super) async fn accept_any(
    listeners: &[&TcpListener],
) -> Result<(usize, TcpStream, SocketAddr), std::io::Error> {
    let mut waits = Vec::with_capacity(listeners.len());
    for (index, listener) in listeners.iter().enumerate() {
        waits.push(
            async move {
                let result = listener.accept().await;
                (index, result)
            }
            .boxed(),
        );
    }
    let ((index, result), _, _) = futures_util::future::select_all(waits).await;
    let (socket, peer) = result?;
    Ok((index, socket, peer))
}
