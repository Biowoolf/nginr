use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use super::background;
use super::dispatch;
use super::listener::{accept_any, accept_quic, Accepted};
use super::quic::{close_quic, drive_quic};
use super::shutdown::{drain, ActiveGuard};
use super::tcp::{drive, TcpServe};
use super::{ServeError, Server};

impl Server {
    pub async fn serve(&self, shutdown: CancellationToken) -> Result<(), ServeError> {
        let slots = Arc::new(Semaphore::new(self.config.max_connections as usize));
        let mut tasks = JoinSet::new();
        background::spawn(
            &mut tasks,
            &self.live,
            &self.config,
            &self.streams,
            &slots,
            &shutdown,
        )
        .await;
        let stream_conn = self.streams.iter().any(|door| door.is_conn());
        let mail_conn = !self.mails.is_empty();
        if self.doors.is_empty() && !stream_conn && !mail_conn {
            shutdown.cancelled().await;
            close_quic(&self.doors);
        } else {
            loop {
                let permit = tokio::select! {
                    () = shutdown.cancelled() => {
                        close_quic(&self.doors);
                        break;
                    },
                    result = slots.clone().acquire_owned() => match result {
                        Ok(permit) => permit,
                        Err(_) => break,
                    },
                };
                let listeners: Vec<&TcpListener> =
                    self.doors.iter().map(|door| &door.listener).collect();
                let quic_doors: Vec<(usize, &quinn::Endpoint, Duration)> = self
                    .doors
                    .iter()
                    .enumerate()
                    .filter_map(|(index, door)| {
                        door.quic
                            .as_ref()
                            .map(|quic| (index, &quic.endpoint, quic.handshake_timeout))
                    })
                    .collect();
                let accepted = tokio::select! {
                    () = shutdown.cancelled() => {
                        close_quic(&self.doors);
                        break;
                    },
                    result = accept_any(&listeners), if !listeners.is_empty() => Accepted::Tcp(result),
                    result = accept_quic(&quic_doors), if !quic_doors.is_empty() => {
                        Accepted::Quic(Box::new(result))
                    },
                    result = crate::stream::accept_conn(&self.streams), if stream_conn => {
                        Accepted::Stream(Box::new(result))
                    },
                    result = crate::mail::accept_conn(&self.mails), if mail_conn => {
                        Accepted::Mail(result)
                    },
                };
                match accepted {
                    Accepted::Tcp(Ok((index, socket, peer))) => {
                        tracing::debug!(%peer, "соединение");
                        let config = self.config.clone();
                        let sites = self.doors[index].sites.clone();
                        let tls = self.doors[index].tls.clone();
                        let http2 = self.doors[index].http2.clone();
                        let alt_svc = self.doors[index].alt_svc.clone();
                        let proxy_protocol = self.doors[index].proxy_protocol;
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
                                },
                                child_stop,
                                live,
                            )
                            .await;
                        });
                    }
                    Accepted::Tcp(Err(source))
                        if source.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    Accepted::Tcp(Err(source)) => return Err(ServeError::Accept { source }),
                    Accepted::Quic(result) => match *result {
                        Ok((index, incoming, handshake_timeout)) => {
                            let peer = incoming.remote_address();
                            tracing::debug!(%peer, "quic");
                            let config = self.config.clone();
                            let sites = self.doors[index].sites.clone();
                            let tls = self.doors[index].tls.clone();
                            self.live.accepted();
                            let live = Arc::clone(&self.live);
                            let active = Arc::clone(&self.live.active);
                            let child_stop = shutdown.clone();
                            let local = self.doors[index].local_addr;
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
                        Err(source) if source.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(source) => return Err(ServeError::Accept { source }),
                    },
                    Accepted::Stream(result) => match *result {
                        Ok(incoming) => {
                            dispatch::spawn_stream(
                                &mut tasks, incoming, permit, &shutdown, &self.live,
                            );
                        }
                        Err(source) if source.kind() == std::io::ErrorKind::Interrupted => continue,
                        Err(source) => return Err(ServeError::Accept { source }),
                    },
                    Accepted::Mail(Ok(incoming)) => {
                        dispatch::spawn_mail(&mut tasks, incoming, permit, &shutdown, &self.live);
                    }
                    Accepted::Mail(Err(source))
                        if source.kind() == std::io::ErrorKind::Interrupted =>
                    {
                        continue;
                    }
                    Accepted::Mail(Err(source)) => return Err(ServeError::Accept { source }),
                }
            }
        }

        drain(&mut tasks, self.config.shutdown_timeout).await;
        self.config.flush_access_logs();
        tracing::info!("остановлен");
        Ok(())
    }
}
