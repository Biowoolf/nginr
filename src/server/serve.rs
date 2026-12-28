use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Semaphore};
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::background;
use super::dispatch;
use super::listener::{accept_any, accept_quic, door_listener, Accepted};
use super::quic::{close_quic, close_retired_quic, drive_quic};
use super::shutdown::{drain, ActiveGuard};
use super::tcp::{drive, TcpServe};
use super::{ServeError, Server, Snapshot};

enum ReadyConn {
    Tcp {
        permit: tokio::sync::OwnedSemaphorePermit,
        socket: TcpStream,
        peer: std::net::SocketAddr,
        snapshot: Snapshot,
        door: usize,
    },
    Fail(ServeError),
}

impl Server {
    pub async fn serve(&self, shutdown: CancellationToken) -> Result<(), ServeError> {
        let start_config = self.snapshot().config;
        let limit = start_config.connection_limit();
        let slots = Arc::new(Semaphore::new(limit));
        let bg = shutdown.child_token();
        let mut tasks = JoinSet::new();
        {
            let _gate = self.reload_gate.lock().await;
            if self.stopping.load(Ordering::SeqCst) {
                return Ok(());
            }
            {
                let mut inner = self.lock();
                inner.serve_stop = Some(shutdown.clone());
                inner.slots = Some(Arc::clone(&slots));
                inner.slot_limit.store(limit, Ordering::SeqCst);
                inner.bg = bg.clone();
                self.republish(&inner);
            }
            self.spawn_udp_workers(&slots, &shutdown);
            let start_config = self.snapshot().config;
            background::spawn_metrics_and_runtime(
                &mut tasks,
                &self.live,
                start_config.as_ref(),
                &shutdown,
                &bg,
            )
            .await;
        }
        let workers = start_config.accept_workers();
        let (ready_tx, mut ready_rx) = mpsc::unbounded_channel();
        let mut accept_workers = Vec::with_capacity(workers);
        for worker in 0..workers {
            let server = self.clone();
            let slots = Arc::clone(&slots);
            let shutdown = shutdown.clone();
            let ready_tx = ready_tx.clone();
            accept_workers.push(tokio::spawn(async move {
                tcp_accept_worker(server, worker, slots, shutdown, ready_tx).await;
            }));
        }
        drop(ready_tx);
        let mut reload = self.reload.subscribe();
        reload.borrow_and_update();
        let mut serve_error = None;
        loop {
            let current = self.snapshot();
            let _ = self.applied.send(*reload.borrow());
            let stream_conn = current.streams.iter().any(|door| door.is_conn());
            let mail_conn = !current.mails.is_empty();
            let quic_doors: Vec<(usize, &quinn::Endpoint, Duration)> = current
                .doors
                .iter()
                .enumerate()
                .filter_map(|(index, door)| {
                    door.quic
                        .as_ref()
                        .map(|quic| (index, &quic.endpoint, quic.handshake_timeout))
                })
                .collect();
            if current.doors.is_empty() && !stream_conn && !mail_conn {
                tokio::select! {
                    () = shutdown.cancelled() => break,
                    changed = reload.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        continue;
                    }
                    Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
                }
                continue;
            }
            let accepted = tokio::select! {
                biased;
                Some(ready) = ready_rx.recv() => {
                    match ready {
                        ReadyConn::Tcp { permit, socket, peer, snapshot, door } => {
                            self.spawn_tcp(&mut tasks, permit, socket, peer, snapshot, door, &shutdown);
                        }
                        ReadyConn::Fail(error) => {
                            serve_error = Some(error);
                            break;
                        }
                    }
                    continue;
                }
                Some(_) = tasks.join_next(), if !tasks.is_empty() => continue,
                result = accept_quic(&quic_doors), if !quic_doors.is_empty() => {
                    Accepted::Quic(Box::new(result))
                },
                result = crate::stream::accept_conn(&current.streams), if stream_conn => {
                    Accepted::Stream(Box::new(result))
                },
                result = crate::mail::accept_conn(&current.mails), if mail_conn => {
                    Accepted::Mail(Box::new(result))
                },
                () = shutdown.cancelled() => {
                    close_quic(&current.doors);
                    break;
                },
                changed = reload.changed() => {
                    if changed.is_err() {
                        close_quic(&current.doors);
                        break;
                    }
                    continue;
                },
            };
            let permit = match slots.clone().acquire_owned().await {
                Ok(permit) => permit,
                Err(_) => break,
            };
            let live_now = self.snapshot();
            match accepted {
                Accepted::Quic(result) => match *result {
                    Ok((index, incoming, handshake_timeout)) => {
                        let peer = incoming.remote_address();
                        tracing::debug!(%peer, "quic");
                        let door = live_now
                            .doors
                            .iter()
                            .find(|door| door.local_addr == current.doors[index].local_addr)
                            .unwrap_or(&current.doors[index]);
                        let config = Arc::clone(&live_now.config);
                        let sites = Arc::clone(&door.sites);
                        let tls = door.tls.clone();
                        self.live.accepted();
                        let live = Arc::clone(&self.live);
                        let active = Arc::clone(&self.live.active);
                        let child_stop = shutdown.clone();
                        let local = door.local_addr;
                        tasks.spawn(async move {
                            let _permit = permit;
                            let _guard = ActiveGuard::enter(&active);
                            drive_quic(
                                incoming,
                                handshake_timeout,
                                peer,
                                config,
                                sites,
                                child_stop,
                                live,
                                local,
                                tls,
                            )
                            .await;
                        });
                    }
                    Err(source) if accept_continues(&source) => {
                        accept_pause(&source).await;
                        continue;
                    }
                    Err(source) => {
                        serve_error = Some(ServeError::Accept { source });
                        break;
                    }
                },
                Accepted::Stream(result) => match *result {
                    Ok((index, mut incoming)) => {
                        if let Some(old) = current.streams.get(index) {
                            if let Some(live) = live_now.streams.iter().find(|door| {
                                door.bind_addr() == old.bind_addr()
                                    && match (door.inet_addr(), old.inet_addr()) {
                                        (Some(live_addr), Some(old_addr)) => live_addr == old_addr,
                                        _ => true,
                                    }
                            }) {
                                live.apply_incoming(&mut incoming);
                            }
                        }
                        dispatch::spawn_stream(&mut tasks, incoming, permit, &shutdown, &self.live);
                    }
                    Err(source) if accept_continues(&source) => {
                        accept_pause(&source).await;
                        continue;
                    }
                    Err(source) => {
                        serve_error = Some(ServeError::Accept { source });
                        break;
                    }
                },
                Accepted::Mail(result) => match *result {
                    Ok((index, mut incoming)) => {
                        if let Some(old) = current.mails.get(index) {
                            if let Some(live) = live_now
                                .mails
                                .iter()
                                .find(|door| door.inet_addr() == old.inet_addr())
                            {
                                live.apply_incoming(&mut incoming);
                            }
                        }
                        dispatch::spawn_mail(&mut tasks, incoming, permit, &shutdown, &self.live);
                    }
                    Err(source) if accept_continues(&source) => {
                        accept_pause(&source).await;
                        continue;
                    }
                    Err(source) => {
                        serve_error = Some(ServeError::Accept { source });
                        break;
                    }
                },
            }
        }

        shutdown.cancel();
        for worker in accept_workers {
            let _ = worker.await;
        }
        let _ = self.applied.send(*self.reload.borrow());
        self.stopping.store(true, Ordering::SeqCst);
        self.stopping_wake.notify_waiters();
        let _gate = self.reload_gate.lock().await;
        let current = self.snapshot();
        current.bg.cancel();
        drain(&mut tasks, current.config.shutdown_timeout).await;
        let (handles, retired, udp) = {
            let mut inner = self.lock();
            inner.stopping = true;
            (
                std::mem::take(&mut inner.runtime),
                std::mem::take(&mut inner.retired_quic),
                std::mem::take(&mut inner.udp),
            )
        };
        close_retired_quic(&retired);
        for handle in handles {
            let bg_done = handle.is_finished();
            if !bg_done {
                handle.abort();
            }
            let _ = handle.await;
        }
        for worker in udp {
            let _ = worker.handle.await;
        }
        current.config.flush_access_logs();
        tracing::info!("остановлен");
        if let Some(error) = serve_error {
            return Err(error);
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_tcp(
        &self,
        tasks: &mut JoinSet<()>,
        permit: tokio::sync::OwnedSemaphorePermit,
        socket: TcpStream,
        peer: std::net::SocketAddr,
        snapshot: Snapshot,
        door: usize,
        shutdown: &CancellationToken,
    ) {
        let Some(accepted) = snapshot.doors.get(door) else {
            return;
        };
        let live_now = self.snapshot();
        if !live_now
            .doors
            .iter()
            .any(|live| live.local_addr == accepted.local_addr)
        {
            return;
        }
        tracing::debug!(%peer, "соединение");
        let config = Arc::clone(&snapshot.config);
        let sites = Arc::clone(&accepted.sites);
        let tls = accepted.tls.clone();
        let http2 = accepted.http2.clone();
        let alt_svc = accepted.alt_svc.clone();
        let proxy_protocol = accepted.proxy_protocol;
        let so_keepalive = accepted.so_keepalive;
        self.live.accepted();
        let live = Arc::clone(&self.live);
        let active = Arc::clone(&self.live.active);
        let child_stop = shutdown.clone();
        tasks.spawn(async move {
            let _permit = permit;
            let _guard = ActiveGuard::enter(&active);
            drive(
                socket,
                peer,
                TcpServe {
                    config,
                    sites,
                    tls,
                    http2,
                    alt_svc,
                    proxy_protocol,
                    so_keepalive,
                },
                child_stop,
                live,
            )
            .await;
        });
    }
}

async fn tcp_accept_worker(
    server: Server,
    worker: usize,
    slots: Arc<Semaphore>,
    shutdown: CancellationToken,
    ready_tx: mpsc::UnboundedSender<ReadyConn>,
) {
    let mut reload = server.reload.subscribe();
    reload.borrow_and_update();
    loop {
        let current = server.snapshot();
        if current.doors.is_empty() {
            tokio::select! {
                () = shutdown.cancelled() => break,
                changed = reload.changed() => {
                    if changed.is_err() {
                        break;
                    }
                }
            }
            continue;
        }
        let listeners: Vec<&TcpListener> = current
            .doors
            .iter()
            .map(|door| door_listener(door, worker))
            .collect();
        let accepted = tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            changed = reload.changed() => {
                if changed.is_err() {
                    break;
                }
                continue;
            }
            result = accept_any(&listeners) => result,
        };
        match accepted {
            Ok((index, socket, peer)) => {
                let permit = tokio::select! {
                    biased;
                    () = shutdown.cancelled() => break,
                    permit = slots.clone().acquire_owned() => match permit {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                };
                if ready_tx
                    .send(ReadyConn::Tcp {
                        permit,
                        socket,
                        peer,
                        snapshot: current,
                        door: index,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Err(source) if accept_continues(&source) => {
                accept_pause(&source).await;
            }
            Err(source) => {
                let _ = ready_tx.send(ReadyConn::Fail(ServeError::Accept { source }));
                break;
            }
        }
    }
}

pub(super) fn resize_slots(slots: &Arc<Semaphore>, limit: &AtomicUsize, next: usize) {
    let prev = limit.load(Ordering::SeqCst);
    if next == prev {
        return;
    }
    if next > prev {
        slots.add_permits(next - prev);
        limit.store(next, Ordering::SeqCst);
        return;
    }
    limit.store(next, Ordering::SeqCst);
    let drop = prev - next;
    let slots = Arc::clone(slots);
    tokio::spawn(async move {
        for _ in 0..drop {
            match slots.acquire().await {
                Ok(permit) => permit.forget(),
                Err(_) => break,
            }
        }
    });
}

/// Временные и ресурсные ошибки `accept` не останавливают процесс.
/// Соединение, которое клиент уже закрыл, тоже пропускается.
fn accept_continues(err: &std::io::Error) -> bool {
    matches!(
        err.kind(),
        std::io::ErrorKind::Interrupted
            | std::io::ErrorKind::ConnectionAborted
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::WouldBlock
            | std::io::ErrorKind::TimedOut
            | std::io::ErrorKind::OutOfMemory
    ) || resource_pressure(err.raw_os_error())
}

fn resource_pressure(code: Option<i32>) -> bool {
    match code {
        #[cfg(unix)]
        Some(24 | 23 | 105) => true, // EMFILE, ENFILE, ENOBUFS
        #[cfg(windows)]
        Some(10024 | 10055) => true, // WSAEMFILE, WSAENOBUFS
        _ => false,
    }
}

async fn accept_pause(err: &std::io::Error) {
    if resource_pressure(err.raw_os_error()) || err.kind() == std::io::ErrorKind::OutOfMemory {
        tracing::warn!(%err, "приём соединения отложен");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

#[cfg(test)]
mod accept_tests {
    use super::{accept_continues, resource_pressure};

    #[test]
    fn transient_accept_errors_do_not_stop_the_server() {
        assert!(accept_continues(&std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "int"
        )));
        assert!(accept_continues(&std::io::Error::new(
            std::io::ErrorKind::ConnectionAborted,
            "aborted"
        )));
        assert!(!accept_continues(&std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "bad"
        )));
        assert!(resource_pressure(Some(24)) || resource_pressure(Some(10024)));
    }
}
