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
use crate::config::AccessLogSink;
use crate::proxy::{Group, ProxyBind, ProxyBindSpec};
use crate::trace::{self, SpanKind};

mod preread;
mod reply;
mod route;
mod tcp;
#[cfg(test)]
mod tests;
mod udp;
mod variables;

use self::preread::*;
pub use self::reply::*;
use self::route::*;
pub use self::tcp::*;
pub use self::udp::*;
pub use self::variables::{StreamSet, StreamVars, StreamVarsCatalog};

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
    /// `proxy_pass` с переменными: раскрывается на каждое соединение (UDP —
    /// на датаграмм) после выполнения `set`. Результат обязан быть
    /// литеральным IP:port или `unix:/path`.
    Dynamic(crate::vars::Template),
}

impl std::fmt::Debug for Pass {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Direct(addr) => formatter.debug_tuple("Direct").field(addr).finish(),
            Self::Group(_) => formatter.write_str("Group"),
            Self::Unix(path) => formatter.debug_tuple("Unix").field(path).finish(),
            Self::Dynamic(_) => formatter.write_str("Dynamic"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Virt {
    pub names: Vec<String>,
    pub preread: bool,
    /// Апстрим; `None` только если задан локальный `return`.
    pub pass: Option<Pass>,
    /// Значение `return`: локальный ответ без подключения к апстриму.
    pub reply: Option<ReturnText>,
    pub connect_timeout: Duration,
    pub session_timeout: Duration,
    pub protocol_timeout: Duration,
    pub next_upstream: bool,
    /// Local source address for upstream TCP/UDP sockets (`proxy_bind`).
    /// `None` lets the OS choose the source address, exactly like an absent
    /// directive or explicit `off`. A variable template is expanded with
    /// session variables on each new upstream attempt, then parsed as a
    /// literal address.
    pub bind: Option<ProxyBindSpec>,
    /// `proxy_bind ... transparent` for new upstream sockets. Default off.
    pub bind_transparent: bool,
    /// `proxy_socket_keepalive on` (default off): SO_KEEPALIVE on new TCP
    /// upstream sockets.
    pub socket_keepalive: bool,
    /// `proxy_upload_rate` / `proxy_download_rate` in bytes/second; zero
    /// disables the direction's limit.
    pub upload_rate: u64,
    pub download_rate: u64,
    /// `proxy_half_close on` (default off): shut down only the write side
    /// after EOF and keep forwarding the other direction until it also ends.
    pub half_close: bool,
    /// `proxy_requests`: сколько клиентских UDP-датаграмм держит один сокет
    /// апстрима. `0` (директива опущена или задана нулём) — без лимита.
    pub proxy_requests: u32,
    /// `proxy_responses`: `None` — ровно один ответ; `Some(n)` — не больше n
    /// датаграмм ответа (`Some(0)` — не читать ответ).
    pub proxy_responses: Option<u32>,
    pub access: Access,
    /// Клиентский TLS-профиль для `proxy_ssl on`. Строится один раз при
    /// загрузке конфига и делится между соединениями (включая resumption).
    pub(crate) proxy_tls: Option<Arc<crate::tls::TlsClientProfile>>,
    /// `ssl_handshake_timeout`, действующий на этом server.
    pub handshake_timeout: Duration,
    /// `set` этого server-а в порядке конфигурации.
    pub sets: Vec<StreamSet>,
    /// Общие определения `map`/`geo` блока `stream`.
    pub var_catalog: Arc<StreamVarsCatalog>,
    /// Действующие `access_log` этого server'а (пусто — `off`). Наследуются
    /// из блока `stream`, если server не задал собственный набор.
    pub access_logs: Vec<Arc<AccessLogSink>>,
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
    /// Серверный TLS-профиль (`listen ... ssl`).
    pub tls: Option<crate::tls::TlsSetup>,
    pub handshake_timeout: Duration,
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
    pub tls: Option<crate::tls::TlsSetup>,
    pub handshake_timeout: Duration,
}

#[derive(Clone)]
enum Listener {
    Tcp(Arc<TcpListener>),
    Udp(Arc<UdpSocket>),
    #[cfg(unix)]
    Unix(Arc<tokio::net::UnixListener>),
}

#[derive(Clone)]
pub struct Bound {
    listener: Listener,
    meta: Meta,
    bind: BindAddr,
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

    pub fn bind_addr(&self) -> &BindAddr {
        &self.bind
    }

    pub fn apply_incoming(&self, incoming: &mut Incoming) {
        match incoming {
            Incoming::Tcp { meta, .. } => *meta = self.meta.clone(),
            #[cfg(unix)]
            Incoming::Unix { meta, .. } => *meta = self.meta.clone(),
        }
    }
}

pub async fn bind_doors(runtime: &Runtime) -> Result<Vec<Bound>, BindFail> {
    bind_doors_reusing(runtime, &[]).await
}

pub async fn bind_doors_reusing(runtime: &Runtime, old: &[Bound]) -> Result<Vec<Bound>, BindFail> {
    bind_doors_reusing_retired(runtime, old, &[]).await
}

pub async fn bind_doors_reusing_retired(
    runtime: &Runtime,
    old: &[Bound],
    retired: &[Bound],
) -> Result<Vec<Bound>, BindFail> {
    let mut pool = old.to_vec();
    pool.extend(retired.iter().cloned());
    let mut used = vec![false; pool.len()];
    let mut doors = Vec::with_capacity(runtime.specs.len());
    for spec in &runtime.specs {
        doors.push(bind_one_reusing(spec, &pool, &mut used).await?);
    }
    Ok(doors)
}

async fn bind_one_reusing(
    spec: &Spec,
    old: &[Bound],
    used: &mut [bool],
) -> Result<Bound, BindFail> {
    if let Some(index) = old.iter().enumerate().find_map(|(index, door)| {
        if used[index] {
            return None;
        }
        (same_stream_bind(&door.bind, &spec.bind) || same_resolved_udp(door, &spec.bind))
            .then_some(index)
    }) {
        used[index] = true;
        return Ok(Bound {
            listener: old[index].listener.clone(),
            meta: stream_meta(spec),
            bind: spec.bind.clone(),
        });
    }
    bind_one(spec).await
}

fn same_resolved_udp(door: &Bound, new: &BindAddr) -> bool {
    match (door.inet_addr(), new) {
        (
            Some(bound),
            BindAddr::Inet {
                addr: new_addr,
                udp: true,
            },
        ) => {
            matches!(door.bind_addr(), BindAddr::Inet { udp: true, .. })
                && new_addr.port() != 0
                && bound == *new_addr
        }
        _ => false,
    }
}

fn same_stream_bind(old: &BindAddr, new: &BindAddr) -> bool {
    match (old, new) {
        (
            BindAddr::Inet {
                addr: old_addr,
                udp: old_udp,
            },
            BindAddr::Inet {
                addr: new_addr,
                udp: new_udp,
            },
        ) => {
            old_udp == new_udp
                && (old_addr == new_addr
                    || (new_addr.port() == 0
                        && old_addr.port() == 0
                        && old_addr.ip() == new_addr.ip()))
        }
        #[cfg(unix)]
        (BindAddr::Unix(old_path), BindAddr::Unix(new_path)) => old_path == new_path,
        _ => false,
    }
}

fn stream_meta(spec: &Spec) -> Meta {
    Meta {
        proxy_protocol: spec.proxy_protocol,
        preread: spec.preread,
        seats: Arc::new(spec.seats.clone()),
        tls: spec.tls.clone(),
        handshake_timeout: spec.handshake_timeout,
    }
}

async fn bind_udp(addr: SocketAddr) -> std::io::Result<UdpSocket> {
    if addr.port() != 0 {
        return UdpSocket::bind(addr).await;
    }
    let mut last = None;
    for _ in 0..1024 {
        let socket = UdpSocket::bind(addr).await?;
        let local = socket.local_addr()?;
        match std::net::TcpListener::bind(local) {
            Ok(_) => return Ok(socket),
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                last = Some(err);
            }
            Err(_) => return Ok(socket),
        }
    }
    Err(last.unwrap_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "нет свободного UDP-порта",
        )
    }))
}

async fn bind_one(spec: &Spec) -> Result<Bound, BindFail> {
    let meta = stream_meta(spec);
    let listener = match &spec.bind {
        BindAddr::Inet { addr, udp: false } => {
            let listener = TcpListener::bind(*addr)
                .await
                .map_err(|source| BindFail::Inet {
                    addr: *addr,
                    source,
                })?;
            Listener::Tcp(Arc::new(listener))
        }
        BindAddr::Inet { addr, udp: true } => {
            let socket = bind_udp(*addr).await.map_err(|source| BindFail::Inet {
                addr: *addr,
                source,
            })?;
            Listener::Udp(Arc::new(socket))
        }
        BindAddr::Unix(path) => bind_unix_listener(path)?,
    };
    Ok(Bound {
        listener,
        meta,
        bind: spec.bind.clone(),
    })
}

#[cfg(unix)]
fn bind_unix_listener(path: &std::path::Path) -> Result<Listener, BindFail> {
    Ok(Listener::Unix(Arc::new(bind_unix(path)?)))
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

pub async fn accept_conn(doors: &[Bound]) -> std::io::Result<(usize, Incoming)> {
    let mut waits = Vec::new();
    for (index, door) in doors.iter().enumerate() {
        match &door.listener {
            Listener::Tcp(listener) => {
                let meta = door.meta.clone();
                waits.push(
                    async move {
                        let (socket, peer) = listener.accept().await?;
                        crate::http::disable_nagle(&socket);
                        Ok((index, Incoming::Tcp { socket, peer, meta }))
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
                        Ok((index, Incoming::Unix { socket, peer, meta }))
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

/// Expand `proxy_bind` with session variables and parse the result as a
/// literal address. `None` is `off` or an absent directive.
pub(super) fn resolve_stream_bind(
    bind: Option<&ProxyBindSpec>,
    variables: &mut StreamVars,
) -> Result<Option<ProxyBind>, ()> {
    match bind {
        None => Ok(None),
        Some(spec) => spec
            .resolve_with(|template| variables.expand(template))
            .map(Some),
    }
}
