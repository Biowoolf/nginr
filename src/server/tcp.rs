use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Http2, Site, TlsSetup};
use crate::extra;
use crate::http;

pub(super) struct TcpServe {
    pub(super) config: Config,
    pub(super) sites: Vec<Site>,
    pub(super) tls: Option<TlsSetup>,
    pub(super) http2: Http2,
    pub(super) alt_svc: Option<hyper::header::HeaderValue>,
}

pub(super) async fn drive(
    socket: TcpStream,
    peer: SocketAddr,
    job: TcpServe,
    shutdown: CancellationToken,
    live: Arc<extra::Live>,
) {
    let TcpServe {
        config,
        sites,
        tls,
        http2,
        alt_svc,
    } = job;
    let local = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(peer.ip(), 0));
    http::disable_nagle(&socket);
    if let Some(setup) = tls {
        let mut handshake = crate::trace::start_root("tls.handshake", 0);
        let mtls = setup.client_auth;
        if handshake.is_recording() {
            handshake.set_str("network", "tcp");
            handshake.set_bool("mtls", mtls);
        }
        let acceptor = tokio_rustls::TlsAcceptor::from(setup.config);
        match timeout(config.read_timeout, acceptor.accept(socket)).await {
            Ok(Ok(stream)) => {
                if handshake.is_recording() {
                    let connection = stream.get_ref().1;
                    handshake.set_str(
                        "version",
                        crate::tls::version_name(connection.protocol_version()),
                    );
                    handshake.set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
                }
                handshake.finish_with("complete");
                let chosen = stream
                    .get_ref()
                    .1
                    .alpn_protocol()
                    .map(|proto| proto.to_vec());
                match chosen.as_deref() {
                    Some(b"h2") if http2.on => {
                        http::serve_h2(
                            stream,
                            peer,
                            &config,
                            &sites,
                            shutdown,
                            http::Transport {
                                https: true,
                                alt_svc: alt_svc.clone(),
                                live: Arc::clone(&live),
                                local,
                            },
                            &http2,
                        )
                        .await;
                    }
                    Some(b"http/1.1") => {
                        http::serve_connection(
                            stream,
                            peer,
                            &config,
                            &sites,
                            shutdown,
                            http::Transport {
                                https: true,
                                alt_svc: alt_svc.clone(),
                                live: Arc::clone(&live),
                                local,
                            },
                        )
                        .await;
                    }
                    None if !http2.on => {
                        http::serve_connection(
                            stream,
                            peer,
                            &config,
                            &sites,
                            shutdown,
                            http::Transport {
                                https: true,
                                alt_svc,
                                live: Arc::clone(&live),
                                local,
                            },
                        )
                        .await;
                    }
                    _ => {}
                }
            }
            Ok(Err(err)) => {
                if handshake.is_recording() {
                    handshake.record_error("tls");
                }
                handshake.finish_with("error");
                tracing::debug!(%peer, %err, "tls");
            }
            Err(_) => {
                if handshake.is_recording() {
                    handshake.record_error("timeout");
                }
                handshake.finish_with("error");
                tracing::debug!(%peer, "tls таймаут");
            }
        }
        return;
    }
    if http2.on {
        match classify(socket, http2.recv_timeout).await {
            Ok(Opened::H2(io)) => {
                http::serve_h2(
                    io,
                    peer,
                    &config,
                    &sites,
                    shutdown,
                    http::Transport {
                        https: false,
                        alt_svc: alt_svc.clone(),
                        live: Arc::clone(&live),
                        local,
                    },
                    &http2,
                )
                .await;
            }
            Ok(Opened::H1(io)) => {
                http::serve_connection(
                    io,
                    peer,
                    &config,
                    &sites,
                    shutdown,
                    http::Transport {
                        https: false,
                        alt_svc,
                        live: Arc::clone(&live),
                        local,
                    },
                )
                .await;
            }
            Err(err) => {
                tracing::debug!(%peer, %err, "http2");
            }
        }
        return;
    }
    http::serve_connection(
        socket,
        peer,
        &config,
        &sites,
        shutdown,
        http::Transport {
            https: false,
            alt_svc,
            live,
            local,
        },
    )
    .await;
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

enum Opened {
    H2(Prefixed<TcpStream>),
    H1(TcpStream),
}

async fn classify(mut socket: TcpStream, wait: Duration) -> io::Result<Opened> {
    let preface = timeout(wait, preface_arrived(&socket))
        .await
        .map_err(|_| io::Error::new(ErrorKind::TimedOut, "таймаут чтения"))??;
    if preface {
        let mut exact = [0u8; 24];
        timeout(wait, socket.read_exact(&mut exact))
            .await
            .map_err(|_| io::Error::new(ErrorKind::TimedOut, "таймаут чтения"))??;
        Ok(Opened::H2(Prefixed {
            prefix: exact.to_vec(),
            pos: 0,
            inner: socket,
        }))
    } else {
        Ok(Opened::H1(socket))
    }
}

async fn preface_arrived(socket: &TcpStream) -> io::Result<bool> {
    let mut buf = [0u8; 24];
    loop {
        socket.readable().await?;
        match socket.peek(&mut buf).await {
            Ok(0) => return Ok(false),
            Ok(n) if n >= H2_PREFACE.len() => return Ok(&buf[..H2_PREFACE.len()] == H2_PREFACE),
            Ok(n) if !H2_PREFACE.starts_with(&buf[..n]) => return Ok(false),
            Ok(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            Err(err) if err.kind() == ErrorKind::WouldBlock => continue,
            Err(err) => return Err(err),
        }
    }
}

struct Prefixed<IO> {
    prefix: Vec<u8>,
    pos: usize,
    inner: IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Prefixed<IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pos < this.prefix.len() {
            let rest = &this.prefix[this.pos..];
            let n = rest.len().min(buf.remaining());
            buf.put_slice(&rest[..n]);
            this.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Prefixed<IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
