use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::Arc;

use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_util::sync::CancellationToken;

use crate::config::{Config, Site};
use crate::trace;

use super::{handle, Call, LimitedIo, Pace, Transport};

pub async fn serve_connection<IO>(
    socket: IO,
    peer: SocketAddr,
    config: &Config,
    sites: Arc<[Site]>,
    shutdown: CancellationToken,
    transport: Transport,
    tls_parent: Option<trace::TraceContext>,
) where
    IO: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let header_limit = config.max_header_bytes as usize;
    let max_body = config.max_body_bytes;
    let max_response_body = config.max_response_body_bytes;
    let read_timeout = config.body_timeout;
    let pace = Arc::new(Pace {
        epoch: AtomicU64::new(0),
        idle_ms: AtomicU64::new(75_000),
    });
    let requests = Arc::new(AtomicU32::new(0));
    let live = Arc::clone(&transport.live);
    let phase = super::phase::PhaseGuard::enter_reading(Arc::clone(&live));
    let io = LimitedIo::new(
        super::phase::PhaseIo::new(
            super::sendfile::SendfileIo::new(socket, transport.sendfile.clone()),
            Arc::clone(&phase),
        ),
        config.header_timeout,
        config.body_timeout,
        config.write_timeout,
        header_limit,
        Arc::clone(&pace),
        true,
    );
    let io = TokioIo::new(io);
    let board = config.challenges.clone();
    let acme_on = !config.acme.is_empty();
    let http_vars = Arc::clone(&config.http_vars);
    let https = transport.https;
    let alt_svc = transport.alt_svc;
    let local = transport.local;
    // H2-сервис hyper исполняет в собственной задаче, поэтому task-local
    // соединения не наследуется автоматически: фиксируем его здесь и
    // выставляем заново вокруг обработки каждого запроса.
    let connection_proxy = crate::server::proxy_protocol::current();
    let sendfile_plan = transport.sendfile.plan.clone();
    let sendfile_done = transport.sendfile.done.clone();
    let sendfile_on = transport.sendfile.sock.is_some();
    let sendfile_conn = transport.sendfile.clone();
    let service = service_fn(move |request| {
        let sites = Arc::clone(&sites);
        let board = board.clone();
        let pace = Arc::clone(&pace);
        let requests = Arc::clone(&requests);
        let http_vars = Arc::clone(&http_vars);
        let alt_svc = alt_svc.clone();
        let live = Arc::clone(&live);
        let connection_proxy = connection_proxy;
        let tls_parent = tls_parent.clone();
        let sendfile_plan = sendfile_plan.clone();
        let sendfile_done = sendfile_done.clone();
        let sendfile_on = sendfile_on;
        let sendfile_conn = sendfile_conn.clone();
        async move {
            let n = requests.fetch_add(1, Ordering::Relaxed) + 1;
            let head_request = request.method() == hyper::Method::HEAD;
            if sendfile_on {
                sendfile_conn.note_request(head_request);
            }
            let request_id = live.request();
            // Box: в debug-сборке состояние await-цепочки H1-запроса
            // (handle → route → auth_request) слишком велико для стека
            // рабочего потока; упаковка не меняет семантику (как в serve_h2).
            let work = Box::pin(handle(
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
                    max_field: 0,
                    h2_idle_ms: 0,
                    alt_svc,
                    live: &live,
                    tls_parent,
                },
            ));
            let response =
                super::sendfile::scope_with(sendfile_plan, sendfile_done, sendfile_on, async {
                    match connection_proxy {
                        Some(info) => crate::server::proxy_protocol::scope(info, work).await,
                        None => work.await,
                    }
                })
                .await;
            Ok::<_, std::convert::Infallible>(response)
        }
    });
    let mut builder = http1::Builder::new();
    builder.max_buf_size(header_limit.max(8 * 1024));
    let conn = builder.serve_connection(io, service).with_upgrades();
    tokio::pin!(conn);
    tokio::select! {
        () = shutdown.cancelled() => {}
        result = &mut conn => {
            if let Err(err) = result {
                tracing::debug!(%peer, %err, "соединение закрыто");
            }
        }
    }
    drop(phase);
}
