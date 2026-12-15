use std::sync::Arc;

use tokio::sync::Semaphore;
use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::extra;

pub(super) async fn spawn(
    tasks: &mut JoinSet<()>,
    live: &Arc<extra::Live>,
    config: &Config,
    streams: &[crate::stream::Bound],
    slots: &Arc<Semaphore>,
    shutdown: &CancellationToken,
) {
    match crate::metrics::interval_from_env() {
        Ok(Some(interval)) => {
            tracing::info!(
                target: "metrics",
                interval_ms = interval.as_millis() as u64,
                "периодические метрики включены"
            );
            let live = Arc::clone(live);
            let config = config.clone();
            let stop = shutdown.clone();
            tasks.spawn(async move {
                crate::metrics::run_periodic(interval, live, config, stop).await;
            });
        }
        Ok(None) => {}
        Err(err) => {
            tracing::error!(
                target: "metrics",
                "{err}; периодические метрики отключены"
            );
        }
    }
    match crate::metrics::endpoint_from_env() {
        Ok(Some(endpoint)) => match crate::metrics::bind_endpoint(&endpoint).await {
            Ok(listener) => {
                let addr = listener
                    .local_addr()
                    .unwrap_or_else(|_| endpoint.listen_addr());
                tracing::info!(
                    target: "metrics",
                    addr = %addr,
                    auth = endpoint.has_token(),
                    "HTTP-эндпоинт метрик запущен"
                );
                let live = Arc::clone(live);
                let config = config.clone();
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    crate::metrics::run_endpoint(listener, endpoint, live, config, stop).await;
                });
            }
            Err(err) => {
                tracing::error!(
                    target: "metrics",
                    "{err}; HTTP-эндпоинт метрик отключён"
                );
            }
        },
        Ok(None) => {}
        Err(err) => {
            tracing::error!(
                target: "metrics",
                "{err}; HTTP-эндпоинт метрик отключён"
            );
        }
    }
    for job in &config.acme {
        let job = job.clone();
        let board = config.challenges.clone();
        let stop = shutdown.clone();
        tasks.spawn(async move {
            crate::acme::maintain(job, board, stop).await;
        });
    }
    for door in streams {
        let Some(socket) = door.udp() else {
            continue;
        };
        let meta = door.meta();
        let slots_udp = Arc::clone(slots);
        let stop = shutdown.clone();
        let active = Arc::clone(&live.active);
        tasks.spawn(async move {
            crate::stream::run_udp(socket, meta, slots_udp, stop, active).await;
        });
    }
}
