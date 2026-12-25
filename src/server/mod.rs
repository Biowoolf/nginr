//! Приём и обслуживание соединений: публичный API `Server`, привязка дверей,
//! HTTP/1, HTTP/2 и HTTP/3 поверх TCP/TLS/QUIC, почта и потоковый прокси.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use tokio::sync::{watch, Mutex as AsyncMutex, Notify};
use tokio_util::sync::CancellationToken;

use crate::config::{load, Config, ConfigError};
use crate::extra;

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

mod background;
mod dispatch;
mod listener;
pub(crate) mod proxy_protocol;
mod quic;
mod reload;
mod serve;
mod shutdown;
mod tcp;
#[cfg(test)]
mod tests;

use self::listener::{bind_door, ListenBind};

#[derive(Debug, thiserror::Error)]
pub enum ServeError {
    #[error("не удалось слушать {addr}: {source}")]
    Bind {
        addr: SocketAddr,
        source: std::io::Error,
    },
    #[error("приём соединения: {source}")]
    Accept { source: std::io::Error },
    #[error("не удалось слушать unix:{path}: {source}")]
    Unix {
        path: String,
        source: std::io::Error,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum ReloadError {
    #[error("{0}")]
    Config(#[from] ConfigError),
    #[error("{0}")]
    Bind(#[from] ServeError),
}

struct Inner {
    doors: Vec<listener::Door>,
    streams: Vec<crate::stream::Bound>,
    mails: Vec<crate::mail::Bound>,
    config: Arc<Config>,
    bg: CancellationToken,
    serve_stop: Option<CancellationToken>,
    slots: Option<Arc<tokio::sync::Semaphore>>,
    slot_limit: Arc<std::sync::atomic::AtomicUsize>,
    runtime: Vec<tokio::task::JoinHandle<()>>,
    retired_quic: Vec<quinn::Endpoint>,
    retired_udp: Vec<crate::stream::Bound>,
    udp: Vec<UdpWorker>,
    stopping: bool,
}

struct UdpWorker {
    socket: Arc<tokio::net::UdpSocket>,
    meta: Arc<Mutex<crate::stream::Meta>>,
    retired: Arc<AtomicBool>,
    wake: Arc<Notify>,
    handle: tokio::task::JoinHandle<()>,
}

#[derive(Clone)]
struct Snapshot {
    doors: Arc<[listener::Door]>,
    streams: Arc<[crate::stream::Bound]>,
    mails: Arc<[crate::mail::Bound]>,
    config: Arc<Config>,
    bg: CancellationToken,
}

fn publish_snapshot(inner: &Inner) -> Snapshot {
    Snapshot {
        doors: Arc::from(inner.doors.clone()),
        streams: Arc::from(inner.streams.clone()),
        mails: Arc::from(inner.mails.clone()),
        config: Arc::clone(&inner.config),
        bg: inner.bg.clone(),
    }
}

#[derive(Clone)]
pub struct Server {
    inner: Arc<Mutex<Inner>>,
    published: Arc<RwLock<Snapshot>>,
    live: Arc<extra::Live>,
    reload: watch::Sender<u64>,
    applied: watch::Sender<u64>,
    reload_gate: Arc<AsyncMutex<()>>,
    stopping: Arc<AtomicBool>,
    stopping_wake: Arc<Notify>,
}

impl Server {
    pub async fn bind(config: Config) -> Result<Self, ServeError> {
        let mut doors = Vec::new();
        if config.serve_http {
            doors.push(
                bind_door(
                    config.listen,
                    config.tls.clone(),
                    config.sites.clone(),
                    config.http2.clone(),
                    config.http3.clone(),
                    config.proxy_protocol,
                    ListenBind {
                        backlog: config.listen_backlog,
                        ipv6only: config.listen_ipv6only,
                        reuseport: config.listen_reuseport,
                        rcvbuf: config.listen_rcvbuf,
                        sndbuf: config.listen_sndbuf,
                        so_keepalive: config.listen_so_keepalive,
                        copies: config.accept_workers(),
                    },
                )
                .await?,
            );
            for extra in &config.others {
                doors.push(
                    bind_door(
                        extra.listen,
                        extra.tls.clone(),
                        extra.sites.clone(),
                        extra.http2.clone(),
                        extra.http3.clone(),
                        extra.proxy_protocol,
                        ListenBind {
                            backlog: extra.backlog,
                            ipv6only: extra.ipv6only,
                            reuseport: extra.reuseport,
                            rcvbuf: extra.rcvbuf,
                            sndbuf: extra.sndbuf,
                            so_keepalive: extra.so_keepalive,
                            copies: config.accept_workers(),
                        },
                    )
                    .await?,
                );
            }
        }
        let streams =
            crate::stream::bind_doors(&config.stream)
                .await
                .map_err(|fail| match fail {
                    crate::stream::BindFail::Inet { addr, source } => {
                        ServeError::Bind { addr, source }
                    }
                    crate::stream::BindFail::Unix { path, source } => {
                        ServeError::Unix { path, source }
                    }
                })?;
        let mails = crate::mail::bind_doors(&config.mail)
            .await
            .map_err(|fail| match fail {
                crate::mail::BindFail::Inet { addr, source } => ServeError::Bind { addr, source },
                crate::mail::BindFail::Unix { path, source } => ServeError::Unix { path, source },
            })?;
        if doors.is_empty() && streams.is_empty() && mails.is_empty() {
            return Err(ServeError::Bind {
                addr: config.listen,
                source: std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "нет listen"),
            });
        }
        let (reload, _) = watch::channel(0);
        let (applied, _) = watch::channel(0);
        let boot = Arc::new(config);
        let inner = Inner {
            doors,
            streams,
            mails,
            config: Arc::clone(&boot),
            bg: CancellationToken::new(),
            serve_stop: None,
            slots: None,
            slot_limit: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            runtime: Vec::new(),
            retired_quic: Vec::new(),
            retired_udp: Vec::new(),
            udp: Vec::new(),
            stopping: false,
        };
        let published = publish_snapshot(&inner);
        Ok(Self {
            inner: Arc::new(Mutex::new(inner)),
            published: Arc::new(RwLock::new(published)),
            live: extra::Live::new(),
            reload,
            applied,
            reload_gate: Arc::new(AsyncMutex::new(())),
            stopping: Arc::new(AtomicBool::new(false)),
            stopping_wake: Arc::new(Notify::new()),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|err| err.into_inner())
    }

    fn snapshot(&self) -> Snapshot {
        self.published
            .read()
            .unwrap_or_else(|err| err.into_inner())
            .clone()
    }

    fn republish(&self, inner: &Inner) {
        let next = publish_snapshot(inner);
        *self
            .published
            .write()
            .unwrap_or_else(|err| err.into_inner()) = next;
    }

    pub fn local_addr(&self) -> SocketAddr {
        let inner = self.lock();
        if let Some(door) = inner.doors.first() {
            return door.local_addr;
        }
        if let Some(addr) = inner.streams.iter().find_map(|door| door.inet_addr()) {
            return addr;
        }
        inner
            .mails
            .iter()
            .find_map(|door| door.inet_addr())
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        let inner = self.lock();
        let mut addrs = Vec::new();
        addrs.extend(inner.doors.iter().map(|door| door.local_addr));
        addrs.extend(inner.streams.iter().filter_map(|door| door.inet_addr()));
        addrs.extend(inner.mails.iter().filter_map(|door| door.inet_addr()));
        addrs
    }

    pub fn active(&self) -> usize {
        self.live.active.load(Ordering::SeqCst)
    }

    /// Перечитывает конфигурацию. Живые клиентские соединения не закрываются.
    /// Ошибка оставляет прежние двери и прежний конфиг.
    pub async fn reload(&self, config: Config) -> Result<(), ReloadError> {
        let _gate = self.reload_gate.lock().await;
        if self.stopping.load(Ordering::SeqCst) {
            return Err(ReloadError::Bind(ServeError::Bind {
                addr: self.local_addr(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotConnected,
                    "сервер останавливается",
                ),
            }));
        }
        let current = self.snapshot();
        self.release_finished_udp();
        let (retired_quic, retired_udp) = {
            let mut retired_quic = {
                let inner = self.lock();
                inner.retired_quic.clone()
            };
            listener::close_idle_retired_quic(&mut retired_quic).await;
            let retired_udp = {
                let mut inner = self.lock();
                inner.retired_quic = retired_quic.clone();
                inner.retired_udp.clone()
            };
            (retired_quic, retired_udp)
        };
        let prepared = reload::prepare(
            config,
            &current.doors,
            &current.streams,
            &current.mails,
            &current.config,
            &retired_quic,
            &retired_udp,
        )
        .await?;
        {
            let mut inner = self.lock();
            if inner.stopping {
                return Err(ReloadError::Bind(ServeError::Bind {
                    addr: inner
                        .doors
                        .first()
                        .map(|door| door.local_addr)
                        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0))),
                    source: std::io::Error::new(
                        std::io::ErrorKind::NotConnected,
                        "сервер останавливается",
                    ),
                }));
            }
            inner.bg.cancel();
            let retired = listener::retire_quic(&inner.doors, &prepared.doors);
            inner.retired_quic.extend(retired);
            inner.doors = prepared.doors;
            inner.streams = prepared.streams;
            inner.mails = prepared.mails;
            inner.config = Arc::new(prepared.config);
            listener::apply_pending_quic(&mut inner.doors);
            let live_quic: Vec<SocketAddr> = inner
                .doors
                .iter()
                .filter_map(|door| {
                    door.quic
                        .as_ref()
                        .and_then(|quic| quic.endpoint.local_addr().ok())
                })
                .collect();
            inner.retired_quic.retain(|endpoint| {
                endpoint
                    .local_addr()
                    .ok()
                    .is_none_or(|addr| !live_quic.contains(&addr))
            });
            if let Some(stop) = inner.serve_stop.as_ref() {
                inner.bg = stop.child_token();
            }
            self.republish(&inner);
        }
        {
            let mut retired_quic = self.lock().retired_quic.clone();
            listener::close_idle_retired_quic(&mut retired_quic).await;
            self.lock().retired_quic = retired_quic;
        }
        let (serve_stop, slots) = {
            let inner = self.lock();
            (inner.serve_stop.clone(), inner.slots.clone())
        };
        if let (Some(stop), Some(slots)) = (serve_stop.as_ref(), slots) {
            let next = self.snapshot();
            let slot_limit = Arc::clone(&self.lock().slot_limit);
            serve::resize_slots(&slots, &slot_limit, next.config.connection_limit());
            let mut tasks = tokio::task::JoinSet::new();
            background::spawn_runtime(&mut tasks, &next.config, &next.bg).await;
            self.refresh_udp_workers(&current.streams, &next.streams, &slots, stop);
            // JoinSet нельзя дропать: drop abort'ит ещё живые фоновые задачи.
            // Сторож держит набор до отмены bg этой генерации.
            let bg = next.bg.clone();
            self.lock().runtime.push(tokio::spawn(async move {
                bg.cancelled().await;
                tasks.abort_all();
                while tasks.join_next().await.is_some() {}
            }));
        }
        let next = self.reload.borrow().wrapping_add(1);
        let _ = self.reload.send(next);
        if serve_stop.is_some() {
            let mut applied = self.applied.subscribe();
            loop {
                if *applied.borrow() >= next || self.stopping.load(Ordering::SeqCst) {
                    break;
                }
                let stopped = self.stopping_wake.notified();
                tokio::pin!(stopped);
                if *applied.borrow() >= next || self.stopping.load(Ordering::SeqCst) {
                    break;
                }
                tokio::select! {
                    changed = applied.changed() => {
                        if changed.is_err() {
                            break;
                        }
                    }
                    () = &mut stopped => break,
                }
            }
        }
        tracing::info!("конфигурация перечитана");
        Ok(())
    }

    pub async fn reload_path(&self, path: &Path) -> Result<(), ReloadError> {
        let config = load(path)?;
        self.reload(config).await
    }

    fn release_finished_udp(&self) {
        let mut inner = self.lock();
        inner.udp.retain(|worker| !worker.handle.is_finished());
        let held: Vec<_> = inner
            .udp
            .iter()
            .map(|worker| Arc::clone(&worker.socket))
            .chain(inner.streams.iter().filter_map(|door| door.udp()))
            .collect();
        inner.retired_udp.retain(|door| {
            door.udp()
                .is_some_and(|socket| held.iter().any(|live| Arc::ptr_eq(live, &socket)))
        });
    }

    fn spawn_udp_workers(&self, slots: &Arc<tokio::sync::Semaphore>, shutdown: &CancellationToken) {
        if !self.lock().udp.is_empty() {
            let current = self.snapshot();
            self.refresh_udp_workers(&current.streams, &current.streams, slots, shutdown);
            return;
        }
        let streams = self.snapshot().streams;
        let mut workers = Vec::new();
        for door in streams.iter() {
            let Some(socket) = door.udp() else {
                continue;
            };
            workers.push(spawn_udp_worker(
                socket,
                door.meta(),
                Arc::clone(slots),
                shutdown.clone(),
                Arc::clone(&self.live.active),
            ));
        }
        self.lock().udp = workers;
    }

    fn refresh_udp_workers(
        &self,
        previous: &[crate::stream::Bound],
        streams: &[crate::stream::Bound],
        slots: &Arc<tokio::sync::Semaphore>,
        shutdown: &CancellationToken,
    ) {
        let mut inner = self.lock();
        inner.udp.retain(|worker| !worker.handle.is_finished());
        for door in streams {
            let Some(socket) = door.udp() else {
                continue;
            };
            if let Some(worker) = inner.udp.iter().find(|worker| {
                Arc::ptr_eq(&worker.socket, &socket)
                    || worker.socket.local_addr().ok() == socket.local_addr().ok()
            }) {
                worker.retired.store(false, Ordering::SeqCst);
                worker.wake.notify_one();
                *worker.meta.lock().unwrap_or_else(|err| err.into_inner()) = door.meta();
                continue;
            }
            inner.udp.push(spawn_udp_worker(
                socket,
                door.meta(),
                Arc::clone(slots),
                shutdown.clone(),
                Arc::clone(&self.live.active),
            ));
        }
        let live_sockets: Vec<_> = streams.iter().filter_map(|door| door.udp()).collect();
        for worker in &inner.udp {
            if !live_sockets
                .iter()
                .any(|socket| Arc::ptr_eq(socket, &worker.socket))
            {
                worker.retired.store(true, Ordering::SeqCst);
                worker.wake.notify_one();
            }
        }
        let previous_retired = inner.retired_udp.clone();
        inner.retired_udp = inner
            .udp
            .iter()
            .filter(|worker| worker.retired.load(Ordering::SeqCst) && !worker.handle.is_finished())
            .filter_map(|worker| {
                previous
                    .iter()
                    .chain(streams.iter())
                    .chain(previous_retired.iter())
                    .find(|door| {
                        door.udp()
                            .is_some_and(|socket| Arc::ptr_eq(&socket, &worker.socket))
                    })
                    .cloned()
            })
            .collect();
    }
}

fn spawn_udp_worker(
    socket: Arc<tokio::net::UdpSocket>,
    meta: crate::stream::Meta,
    slots: Arc<tokio::sync::Semaphore>,
    shutdown: CancellationToken,
    active: Arc<std::sync::atomic::AtomicUsize>,
) -> UdpWorker {
    let meta = Arc::new(Mutex::new(meta));
    let worker_meta = Arc::clone(&meta);
    let worker_socket = Arc::clone(&socket);
    let retired = Arc::new(AtomicBool::new(false));
    let worker_retired = Arc::clone(&retired);
    let wake = Arc::new(Notify::new());
    let worker_wake = Arc::clone(&wake);
    let handle = tokio::spawn(async move {
        crate::stream::run_udp_live(
            worker_socket,
            worker_meta,
            slots,
            shutdown,
            active,
            worker_retired,
            worker_wake,
        )
        .await;
    });
    UdpWorker {
        socket,
        meta,
        retired,
        wake,
        handle,
    }
}

impl Server {
    #[cfg(test)]
    fn share_active(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.live.active)
    }
}
