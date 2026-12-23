use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Http2, Site};
use crate::trace;

use super::{
    handle, Call, LimitedIo, Pace, Transport, H2_CHUNK, H2_LOCAL_ERROR_RESET_STREAMS,
    H2_PENDING_RESET_STREAMS,
};

#[allow(clippy::too_many_arguments)]
pub async fn serve_h2<IO>(
    socket: IO,
    peer: SocketAddr,
    config: &Config,
    sites: &[Site],
    shutdown: CancellationToken,
    transport: Transport,
    http2: &Http2,
    tls_parent: Option<trace::TraceContext>,
) where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let max_body = config.max_body_bytes;
    let max_response_body = config.max_response_body_bytes;
    let header_limit = config.max_header_bytes as usize;
    let read_timeout = config.body_timeout;
    let max_field = http2.max_field_size;
    let chunk = http2.chunk_size;
    let max_requests = http2.max_requests;
    let h2_idle_ms = u64::try_from(http2.idle_timeout.as_millis()).unwrap_or(180_000);
    let sites = sites.to_vec();
    let pace = Arc::new(Pace {
        epoch: AtomicU64::new(0),
        idle_ms: AtomicU64::new(h2_idle_ms),
    });
    let requests = Arc::new(AtomicU32::new(0));
    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    let live = Arc::clone(&transport.live);
    let phase = super::phase::PhaseGuard::enter_reading(Arc::clone(&live));
    let io = LimitedIo::new(
        super::phase::PhaseIo::new(socket, Arc::clone(&phase)),
        http2.recv_timeout,
        http2.recv_timeout,
        config.write_timeout,
        config.max_header_bytes as usize,
        Arc::clone(&pace),
        false,
    );
    let io = TokioIo::new(io);
    let board = config.challenges.clone();
    let acme_on = !config.acme.is_empty();
    let http_vars = Arc::clone(&config.http_vars);
    let https = transport.https;
    let alt_svc = transport.alt_svc;
    let local = transport.local;
    let connection_proxy = crate::server::proxy_protocol::current();
    let service = service_fn(move |request| {
        let sites = sites.clone();
        let board = board.clone();
        let pace = Arc::clone(&pace);
        let requests = Arc::clone(&requests);
        let http_vars = Arc::clone(&http_vars);
        let stop_tx = stop_tx.clone();
        let alt_svc = alt_svc.clone();
        let live = Arc::clone(&live);
        let connection_proxy = connection_proxy;
        let tls_parent = tls_parent.clone();
        async move {
            let n = requests.fetch_add(1, Ordering::Relaxed) + 1;
            let request_id = live.request();
            // Box: в debug-сборке состояние await-цепочки H2-запроса
            // (handle → route → auth_request) слишком велико для стека
            // рабочего потока; упаковка не меняет семантику.
            let work = Box::pin(H2_CHUNK.scope(chunk, async move {
                handle(
                    request,
                    Call {
                        request_id,
                        peer,
                        sites: &sites,
                        challenges: &board,
                        acme_on,
                        max_body,
                        max_response_body,
                        read_timeout,
                        max_header: header_limit,
                        request_number: n,
                        pace: &pace,
                        https,
                        local,
                        http_vars: &http_vars,
                        max_field,
                        h2_idle_ms,
                        alt_svc,
                        live: &live,
                        tls_parent,
                    },
                )
                .await
            }));
            let response = match connection_proxy {
                Some(info) => crate::server::proxy_protocol::scope(info, work).await,
                None => work.await,
            };
            if n >= max_requests {
                let _ = stop_tx.send(true);
            }
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let mut builder = http2::Builder::new(TokioExecutor::new());
    builder
        .max_concurrent_streams(http2.max_concurrent_streams)
        .max_header_list_size(http2.max_header_size)
        .max_pending_accept_reset_streams(H2_PENDING_RESET_STREAMS)
        .max_local_error_reset_streams(Some(H2_LOCAL_ERROR_RESET_STREAMS))
        .timer(TokioTimer::new())
        .keep_alive_interval(http2.idle_timeout)
        .keep_alive_timeout(http2.recv_timeout);
    let conn = builder.serve_connection(io, service);
    tokio::pin!(conn);
    tokio::select! {
        () = shutdown.cancelled() => {
            conn.as_mut().graceful_shutdown();
            let _ = (&mut conn).await;
        }
        result = &mut conn => {
            if let Err(err) = result {
                tracing::debug!(%peer, %err, "соединение закрыто");
            }
        }
        changed = stop_rx.changed() => {
            if changed.is_ok() {
                conn.as_mut().graceful_shutdown();
                let _ = (&mut conn).await;
            }
        }
    }
    drop(phase);
}
