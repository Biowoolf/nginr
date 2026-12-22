use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;

use futures_util::future::FutureExt;
use tokio::net::{TcpListener, TcpStream};

use crate::config::{Http2, Http3, Site, TlsSetup};

use super::quic::quic_endpoint;
use super::ServeError;

pub(super) struct Door {
    pub(super) listener: TcpListener,
    pub(super) local_addr: SocketAddr,
    pub(super) tls: Option<TlsSetup>,
    pub(super) sites: Vec<Site>,
    pub(super) http2: Http2,
    pub(super) proxy_protocol: bool,
    pub(super) quic: Option<QuicDoor>,
    pub(super) alt_svc: Option<hyper::header::HeaderValue>,
}

pub(super) struct QuicDoor {
    pub(super) endpoint: quinn::Endpoint,
    pub(super) handshake_timeout: Duration,
}

pub(super) enum Accepted {
    Tcp(Result<(usize, TcpStream, SocketAddr), std::io::Error>),
    Quic(Box<Result<(usize, quinn::Incoming, Duration), std::io::Error>>),
    Stream(Box<std::io::Result<crate::stream::Incoming>>),
    Mail(std::io::Result<crate::mail::Incoming>),
}

pub(super) async fn bind_door(
    addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
) -> Result<Door, ServeError> {
    // Порт 0 выбирает система. На Windows выбранный порт иногда запрещён для
    // UDP, хотя TCP уже открылся: HTTP/3 тогда берёт другую пару сокетов.
    if addr.port() != 0 {
        return bind_door_once(addr, tls, sites, http2, http3, proxy_protocol).await;
    }
    let mut last = None;
    for _ in 0..8 {
        match bind_door_once(
            addr,
            tls.clone(),
            sites.clone(),
            http2.clone(),
            http3.clone(),
            proxy_protocol,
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

async fn bind_door_once(
    addr: SocketAddr,
    tls: Option<TlsSetup>,
    sites: Vec<Site>,
    http2: Http2,
    http3: Http3,
    proxy_protocol: bool,
) -> Result<Door, ServeError> {
    let listener = TcpListener::bind(addr)
        .await
        .map_err(|source| ServeError::Bind { addr, source })?;
    let local_addr = listener
        .local_addr()
        .map_err(|source| ServeError::Bind { addr, source })?;
    tracing::info!(%local_addr, "слушаю");
    let (quic, alt_svc) = if http3.on {
        let tls = tls.clone().ok_or_else(|| ServeError::Bind {
            addr: local_addr,
            source: io::Error::new(ErrorKind::InvalidInput, "quic без сертификата"),
        })?;
        let endpoint = quic_endpoint(local_addr, &tls, &http3).await?;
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
        )
    } else {
        (None, None)
    };
    Ok(Door {
        listener,
        local_addr,
        tls,
        sites,
        http2,
        proxy_protocol,
        quic,
        alt_svc,
    })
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
