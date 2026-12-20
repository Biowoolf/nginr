use std::io::{self, ErrorKind};
use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use hyper::body::Incoming;
use hyper::{Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;

use crate::http::{text_response, RespBody};
use crate::proxy::{connect_upstream, Proxy, Target};

use super::response::full_body;
use super::transport::content_length;

pub(crate) async fn connect(
    mut request: Request<Incoming>,
    proxy: &Proxy,
    max_body: u64,
) -> Response<RespBody> {
    match content_length(request.headers()) {
        Err(()) => return text_response(StatusCode::BAD_REQUEST),
        Ok(Some(len)) if len > max_body => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Ok(_) => {}
    }
    let Some(addr) = proxy_addrs(proxy).into_iter().next() else {
        return text_response(StatusCode::BAD_GATEWAY);
    };
    // Same timeout and first-address-only contract as before, but the socket
    // now honours `proxy_bind` and `proxy_socket_keepalive` through the shared
    // upstream transport. A bind/peer family mismatch is a per-attempt connect
    // error here (502); the tunnel historically does not retry another address.
    let bind = match proxy.connect_bind() {
        Ok(bind) => bind,
        Err(()) => return text_response(StatusCode::BAD_GATEWAY),
    };
    let upstream = match timeout(
        proxy.connect_timeout,
        connect_upstream(addr, bind, proxy.socket_keepalive, proxy.bind_transparent),
    )
    .await
    {
        Ok(Ok(stream)) => {
            crate::http::disable_nagle(&stream);
            stream
        }
        Ok(Err(_)) => return text_response(StatusCode::BAD_GATEWAY),
        Err(_) => return text_response(StatusCode::GATEWAY_TIMEOUT),
    };
    let upgraded = hyper::upgrade::on(&mut request);
    let read_timeout = proxy.read_timeout;
    let send_timeout = proxy.send_timeout;
    tokio::spawn(async move {
        let Ok(upgraded) = upgraded.await else {
            return;
        };
        let client = TokioIo::new(upgraded);
        let (client_read, client_write) = tokio::io::split(client);
        let (upstream_read, upstream_write) = tokio::io::split(upstream);
        let _ = tokio::join!(
            pipe(client_read, upstream_write, send_timeout),
            pipe(upstream_read, client_write, read_timeout),
        );
    });
    let mut response = Response::new(full_body(Bytes::new()));
    *response.status_mut() = StatusCode::OK;
    response
}

fn proxy_addrs(proxy: &Proxy) -> Vec<SocketAddr> {
    match &proxy.target {
        Target::Addr(addr) => vec![*addr],
        Target::Group(group) => group.live_addrs(),
        Target::Host(host) => host.startup_addrs().to_vec(),
    }
}
async fn pipe<R, W>(mut from: R, mut to: W, limit: Duration) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0u8; 8192];
    loop {
        let n = match timeout(limit, from.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => n,
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(io::Error::new(ErrorKind::TimedOut, "таймаут")),
        };
        match timeout(limit, to.write_all(&buf[..n])).await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => return Err(err),
            Err(_) => return Err(io::Error::new(ErrorKind::TimedOut, "таймаут")),
        }
    }
    let _ = timeout(limit, to.shutdown()).await;
    Ok(())
}
