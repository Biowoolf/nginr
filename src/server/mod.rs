//! Приём и обслуживание соединений: публичный API `Server`, привязка дверей,
//! HTTP/1, HTTP/2 и HTTP/3 поверх TCP/TLS/QUIC, почта и потоковый прокси.

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::sync::Arc;

use crate::config::Config;
use crate::extra;

#[cfg(test)]
use std::sync::atomic::AtomicUsize;

mod background;
mod dispatch;
mod listener;
pub(crate) mod proxy_protocol;
mod quic;
mod serve;
mod shutdown;
mod tcp;
#[cfg(test)]
mod tests;

use self::listener::bind_door;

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

pub struct Server {
    doors: Vec<listener::Door>,
    streams: Vec<crate::stream::Bound>,
    mails: Vec<crate::mail::Bound>,
    config: Config,
    live: Arc<extra::Live>,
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
            })?;
        if doors.is_empty() && streams.is_empty() && mails.is_empty() {
            return Err(ServeError::Bind {
                addr: config.listen,
                source: std::io::Error::new(std::io::ErrorKind::AddrNotAvailable, "нет listen"),
            });
        }
        Ok(Self {
            doors,
            streams,
            mails,
            config,
            live: extra::Live::new(),
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        if let Some(door) = self.doors.first() {
            return door.local_addr;
        }
        if let Some(addr) = self.streams.iter().find_map(|door| door.inet_addr()) {
            return addr;
        }
        self.mails
            .iter()
            .find_map(|door| door.inet_addr())
            .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 0)))
    }

    pub fn local_addrs(&self) -> Vec<SocketAddr> {
        if !self.doors.is_empty() {
            return self.doors.iter().map(|door| door.local_addr).collect();
        }
        let streams: Vec<SocketAddr> = self
            .streams
            .iter()
            .filter_map(|door| door.inet_addr())
            .collect();
        if !streams.is_empty() {
            return streams;
        }
        self.mails
            .iter()
            .filter_map(|door| door.inet_addr())
            .collect()
    }

    pub fn active(&self) -> usize {
        self.live.active.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn share_active(&self) -> Arc<AtomicUsize> {
        Arc::clone(&self.live.active)
    }
}
