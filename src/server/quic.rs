use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Http3, Site, TlsSetup};
use crate::extra;
use crate::http;

use super::listener::Door;
use super::ServeError;

const H3_UNI_STREAMS: u32 = 8;

pub(super) fn quic_server_config(
    local_addr: SocketAddr,
    tls: &TlsSetup,
    http3: &Http3,
) -> Result<quinn::ServerConfig, ServeError> {
    let rustls_config = crate::tls::quic_rustls(tls).map_err(|message| ServeError::Bind {
        addr: local_addr,
        source: io::Error::new(ErrorKind::InvalidInput, message),
    })?;
    let crypto =
        quinn::crypto::rustls::QuicServerConfig::try_from(rustls_config).map_err(|_| {
            ServeError::Bind {
                addr: local_addr,
                source: io::Error::new(ErrorKind::InvalidInput, "HTTP/3 требует TLSv1.3"),
            }
        })?;
    let mut server = quinn::ServerConfig::with_crypto(Arc::new(crypto));
    let idle =
        quinn::IdleTimeout::try_from(http3.handshake_timeout).map_err(|_| ServeError::Bind {
            addr: local_addr,
            source: io::Error::new(ErrorKind::InvalidInput, "quic_handshake_timeout"),
        })?;
    let mut transport = quinn::TransportConfig::default();
    transport
        .max_concurrent_bidi_streams(quinn::VarInt::from_u32(http3.max_concurrent_streams))
        .max_concurrent_uni_streams(quinn::VarInt::from_u32(H3_UNI_STREAMS))
        .max_idle_timeout(Some(idle));
    server.transport = Arc::new(transport);
    Ok(server)
}

pub(super) async fn quic_endpoint(
    local_addr: SocketAddr,
    tls: &TlsSetup,
    http3: &Http3,
) -> Result<quinn::Endpoint, ServeError> {
    let server = quic_server_config(local_addr, tls, http3)?;
    let udp = UdpSocket::bind(local_addr)
        .await
        .map_err(|source| ServeError::Bind {
            addr: local_addr,
            source,
        })?;
    let socket = udp.into_std().map_err(|source| ServeError::Bind {
        addr: local_addr,
        source,
    })?;
    quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server),
        socket,
        Arc::new(quinn::TokioRuntime),
    )
    .map_err(|source| ServeError::Bind {
        addr: local_addr,
        source,
    })
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn drive_quic(
    incoming: quinn::Incoming,
    handshake_timeout: Duration,
    peer: SocketAddr,
    config: Arc<Config>,
    sites: Arc<[Site]>,
    shutdown: CancellationToken,
    live: Arc<extra::Live>,
    local: SocketAddr,
    tls: Option<TlsSetup>,
) {
    let mut handshake = crate::trace::start_root("tls.handshake", 0);
    if handshake.is_recording() {
        handshake.set_str("network", "udp");
        handshake.set_str("version", "TLSv1.3");
        handshake.set_str("alpn", "h3");
        handshake.set_bool("mtls", false);
    }
    let connecting = match incoming.accept() {
        Ok(connecting) => connecting,
        Err(err) => {
            if handshake.is_recording() {
                handshake.record_error("tls");
            }
            handshake.finish_with("error");
            tracing::debug!(%peer, ?err, "quic");
            return;
        }
    };
    let connection = match timeout(handshake_timeout, connecting).await {
        Ok(Ok(connection)) => connection,
        Ok(Err(err)) => {
            if handshake.is_recording() {
                handshake.record_error("tls");
            }
            handshake.finish_with("error");
            tracing::debug!(%peer, ?err, "quic");
            return;
        }
        Err(_) => {
            if handshake.is_recording() {
                handshake.record_error("timeout");
            }
            handshake.finish_with("error");
            tracing::debug!(%peer, "quic таймаут");
            return;
        }
    };
    if let Some(setup) = &tls {
        let chain: Vec<Vec<u8>> = connection
            .peer_identity()
            .and_then(|identity| {
                identity
                    .downcast::<Vec<rustls::pki_types::CertificateDer<'static>>>()
                    .ok()
            })
            .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
            .unwrap_or_default();
        if !setup.verify_client_ocsp(&chain).await {
            connection.close(quinn::VarInt::from_u32(0), b"client ocsp rejected");
            if handshake.is_recording() {
                handshake.record_error("tls");
            }
            handshake.finish_with("error");
            tracing::debug!(%peer, "quic ocsp");
            return;
        }
    }
    let tls_context = handshake.context();
    handshake.finish_with("complete");
    http::serve_h3(
        connection,
        peer,
        Arc::clone(&config),
        Arc::clone(&sites),
        shutdown,
        live,
        local,
        Some(tls_context),
    )
    .await;
}

pub(super) fn close_quic(doors: &[Door]) {
    for door in doors {
        if let Some(quic) = &door.quic {
            quic.endpoint.close(quinn::VarInt::from_u32(0), b"");
        }
    }
}

pub(super) fn close_retired_quic(endpoints: &[quinn::Endpoint]) {
    for endpoint in endpoints {
        endpoint.close(quinn::VarInt::from_u32(0), b"");
    }
}
