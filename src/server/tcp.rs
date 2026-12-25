use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Http2, Site, TlsSetup};
use crate::extra;
use crate::http;

pub(super) struct TcpServe {
    pub(super) config: Arc<Config>,
    pub(super) sites: Arc<[Site]>,
    pub(super) tls: Option<TlsSetup>,
    pub(super) http2: Http2,
    pub(super) alt_svc: Option<hyper::header::HeaderValue>,
    /// На этом listener'е перед HTTP обязателен PROXY protocol заголовок.
    pub(super) proxy_protocol: bool,
    pub(super) so_keepalive: Option<crate::config::KeepAlive>,
}

pub(super) async fn drive(
    mut socket: TcpStream,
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
        proxy_protocol,
        so_keepalive,
    } = job;
    let local = socket
        .local_addr()
        .unwrap_or_else(|_| SocketAddr::new(peer.ip(), 0));
    http::disable_nagle(&socket);
    super::listener::apply_keepalive(&socket, so_keepalive);
    // PROXY-заголовок читается до всего остального: до TLS/HTTP/2 классификации
    // и до HTTP-парсера. Всё, что прочитано после заголовка (возможные байты
    // уже начавшегося запроса), возвращается в поток через Prefixed.
    let mut prefix = Vec::new();
    let mut proxy = None;
    if proxy_protocol {
        match crate::server::proxy_protocol::read_header(&mut socket, config.header_timeout).await {
            Ok((info, rest)) => {
                proxy = Some(info);
                prefix = rest;
            }
            Err(()) => {
                // Нет/битый/зависший заголовок: закрываем без HTTP-ответа.
                tracing::debug!(%peer, "proxy_protocol: заголовок не принят");
                return;
            }
        }
    }
    let sendfile = if tls.is_none() {
        socket2::SockRef::from(&socket)
            .try_clone()
            .ok()
            .map(|cloned| std::sync::Arc::new(std::net::TcpStream::from(cloned)))
    } else {
        None
    };
    let stream = Prefixed {
        prefix,
        pos: 0,
        inner: socket,
    };
    let run = async move {
        if let Some(setup) = tls {
            let mut handshake = crate::trace::start_root("tls.handshake", 0);
            let mtls = setup.client_auth;
            if handshake.is_recording() {
                handshake.set_str("network", "tcp");
                handshake.set_bool("mtls", mtls);
            }
            match accept_tls(&setup, stream, config.header_timeout).await {
                Ok(stream) => {
                    if handshake.is_recording() {
                        let connection = stream.get_ref().1;
                        handshake.set_str(
                            "version",
                            crate::tls::version_name(connection.protocol_version()),
                        );
                        handshake
                            .set_str("alpn", crate::tls::alpn_name(connection.alpn_protocol()));
                    }
                    let tls_context = handshake.context();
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
                                config.as_ref(),
                                sites.as_ref(),
                                shutdown,
                                http::Transport {
                                    https: true,
                                    alt_svc: alt_svc.clone(),
                                    live: Arc::clone(&live),
                                    local,
                                    sendfile: crate::http::sendfile_none(),
                                },
                                &http2,
                                Some(tls_context.clone()),
                            )
                            .await;
                        }
                        Some(b"http/1.1") => {
                            http::serve_connection(
                                stream,
                                peer,
                                config.as_ref(),
                                sites.as_ref(),
                                shutdown,
                                http::Transport {
                                    https: true,
                                    alt_svc: alt_svc.clone(),
                                    live: Arc::clone(&live),
                                    local,
                                    sendfile: crate::http::sendfile_none(),
                                },
                                Some(tls_context.clone()),
                            )
                            .await;
                        }
                        None if !http2.on => {
                            http::serve_connection(
                                stream,
                                peer,
                                config.as_ref(),
                                sites.as_ref(),
                                shutdown,
                                http::Transport {
                                    https: true,
                                    alt_svc,
                                    live: Arc::clone(&live),
                                    local,
                                    sendfile: crate::http::sendfile_none(),
                                },
                                Some(tls_context),
                            )
                            .await;
                        }
                        _ => {}
                    }
                }
                Err(TlsAccept::Failed(err)) => {
                    if handshake.is_recording() {
                        handshake.record_error("tls");
                    }
                    handshake.finish_with("error");
                    tracing::debug!(%peer, %err, "tls");
                }
                Err(TlsAccept::Timeout) => {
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
            match classify(stream, http2.recv_timeout).await {
                Ok(Opened::H2(io)) => {
                    http::serve_h2(
                        io,
                        peer,
                        config.as_ref(),
                        sites.as_ref(),
                        shutdown,
                        http::Transport {
                            https: false,
                            alt_svc: alt_svc.clone(),
                            live: Arc::clone(&live),
                            local,
                            sendfile: crate::http::sendfile_none(),
                        },
                        &http2,
                        None,
                    )
                    .await;
                }
                Ok(Opened::H1(io)) => {
                    http::serve_connection(
                        io,
                        peer,
                        config.as_ref(),
                        sites.as_ref(),
                        shutdown,
                        http::Transport {
                            https: false,
                            alt_svc,
                            live: Arc::clone(&live),
                            local,
                            sendfile: crate::http::sendfile_plain(sendfile.clone()),
                        },
                        None,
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
            stream,
            peer,
            config.as_ref(),
            sites.as_ref(),
            shutdown,
            http::Transport {
                https: false,
                alt_svc,
                live,
                local,
                sendfile: crate::http::sendfile_plain(sendfile),
            },
            None,
        )
        .await;
    };
    match proxy {
        Some(info) => crate::server::proxy_protocol::scope(info, run).await,
        None => run.await,
    }
}

enum TlsAccept {
    Failed(io::Error),
    Timeout,
}

async fn accept_tls<S>(
    setup: &TlsSetup,
    stream: S,
    read_timeout: Duration,
) -> Result<tokio_rustls::server::TlsStream<S>, TlsAccept>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let stream = if !setup.acme_tls_alpn {
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::clone(&setup.config));
        match timeout(read_timeout, acceptor.accept(stream)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return Err(TlsAccept::Failed(err)),
            Err(_) => return Err(TlsAccept::Timeout),
        }
    } else {
        let deadline = tokio::time::Instant::now() + read_timeout;
        let acceptor =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream);
        let start = match tokio::time::timeout_at(deadline, acceptor).await {
            Ok(Ok(start)) => start,
            Ok(Err(err)) => return Err(TlsAccept::Failed(err)),
            Err(_) => return Err(TlsAccept::Timeout),
        };
        let chosen = setup.handshake_config(start.client_hello());
        match tokio::time::timeout_at(deadline, start.into_stream(chosen)).await {
            Ok(Ok(stream)) => stream,
            Ok(Err(err)) => return Err(TlsAccept::Failed(err)),
            Err(_) => return Err(TlsAccept::Timeout),
        }
    };
    let chain: Vec<Vec<u8>> = stream
        .get_ref()
        .1
        .peer_certificates()
        .map(|certs| certs.iter().map(|cert| cert.as_ref().to_vec()).collect())
        .unwrap_or_default();
    if !setup.verify_client_ocsp(&chain).await {
        return Err(TlsAccept::Failed(io::Error::new(
            ErrorKind::PermissionDenied,
            "клиентский OCSP отклонён",
        )));
    }
    Ok(stream)
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

enum Opened<S> {
    H2(Prefixed<S>),
    H1(Prefixed<S>),
}

/// Определить, начинается ли поток с HTTP/2 client preface. Уже прочитанные
/// байты не теряются: и для H1, и для H2 они возвращаются в начало потока.
async fn classify<S>(mut io: S, wait: Duration) -> io::Result<Opened<S>>
where
    S: AsyncRead + Unpin,
{
    let start = Instant::now();
    let mut seen = Vec::with_capacity(H2_PREFACE.len());
    let mut tmp = [0u8; H2_PREFACE.len()];
    loop {
        if !H2_PREFACE.starts_with(&seen) {
            return Ok(Opened::H1(Prefixed {
                prefix: seen,
                pos: 0,
                inner: io,
            }));
        }
        if seen.len() == H2_PREFACE.len() {
            return Ok(Opened::H2(Prefixed {
                prefix: seen,
                pos: 0,
                inner: io,
            }));
        }
        let left = wait.saturating_sub(start.elapsed());
        if left.is_zero() {
            return Err(io::Error::new(ErrorKind::TimedOut, "таймаут чтения"));
        }
        let room = H2_PREFACE.len() - seen.len();
        let n = match timeout(left, io.read(&mut tmp[..room])).await {
            Err(_) => return Err(io::Error::new(ErrorKind::TimedOut, "таймаут чтения")),
            Ok(result) => result?,
        };
        if n == 0 {
            return Ok(Opened::H1(Prefixed {
                prefix: seen,
                pos: 0,
                inner: io,
            }));
        }
        seen.extend_from_slice(&tmp[..n]);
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
