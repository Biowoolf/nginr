use std::sync::Arc;

use tokio::task::JoinSet;
use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::extra;

pub(super) async fn spawn_metrics_and_runtime(
    tasks: &mut JoinSet<()>,
    live: &Arc<extra::Live>,
    config: &Config,
    metrics_stop: &CancellationToken,
    runtime_stop: &CancellationToken,
) {
    spawn_metrics(tasks, live, config, metrics_stop).await;
    spawn_runtime(tasks, config, runtime_stop).await;
}

pub(super) async fn spawn_runtime(
    tasks: &mut JoinSet<()>,
    config: &Config,
    shutdown: &CancellationToken,
) {
    spawn_workers(tasks, config, shutdown).await;
}

async fn spawn_metrics(
    tasks: &mut JoinSet<()>,
    live: &Arc<extra::Live>,
    config: &Config,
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
}

async fn spawn_workers(tasks: &mut JoinSet<()>, config: &Config, shutdown: &CancellationToken) {
    if config
        .acme
        .iter()
        .any(|job| job.challenge == crate::acme::ChallengeKind::Dns01)
    {
        let board = config.challenges.clone();
        let stop = shutdown.clone();
        tasks.spawn(async move {
            crate::acme::serve_dns(board, stop).await;
        });
    }
    for job in &config.acme {
        let refresh = crate::acme::job_refreshes_staple(job);
        let maintain_job = job.clone();
        let refresh_job = job.clone();
        let board = config.challenges.clone();
        let stop = shutdown.clone();
        tasks.spawn(async move {
            crate::acme::maintain(maintain_job, board, stop).await;
        });
        if refresh {
            let stop = shutdown.clone();
            tasks.spawn(async move {
                crate::acme::maintain_staple(refresh_job, stop).await;
            });
        }
    }
    spawn_file_staple_refresh(tasks, config, shutdown);

    // CACHE-04 loader + M1 manager: по одному task'у каждого на уникальную
    // зону кэша. Идентичность зоны — `Arc`, а не имя: клонированный Config и
    // несколько location/server делят один и тот же Arc<CacheZone>.
    // Повторный serve() с тем же Arc второй loader не запускает
    // (claim_loader()); manager живёт до отмены и после завершения task'а
    // может быть поднят следующим serve() (claim_manager()).
    let mut seen_zones: std::collections::HashSet<usize> = std::collections::HashSet::new();
    let sites = config.sites.iter().chain(
        config
            .others
            .iter()
            .flat_map(|endpoint| endpoint.sites.iter()),
    );
    for site in sites {
        for location in &site.locations {
            let Some(zone) = location
                .proxy
                .as_ref()
                .and_then(|proxy| proxy.cache.as_ref())
            else {
                continue;
            };
            if !seen_zones.insert(Arc::as_ptr(zone) as usize) {
                continue;
            }
            let zone = Arc::clone(zone);
            // `loader_started` выставляется синхронно здесь, до первого
            // запроса: ensure_index() больше не уйдёт в полный скан.
            // Если loader уже был запущен (повторный serve с тем же Arc),
            // manager всё равно нужно попытаться поднять: это независимый
            // долгоживущий task.
            if zone.claim_loader() {
                let loader_zone = Arc::clone(&zone);
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    loader_zone.run_loader(stop).await;
                });
            }
            if zone.claim_manager() {
                let stop = shutdown.clone();
                tasks.spawn(async move {
                    zone.run_manager(stop).await;
                });
            }
        }
    }
}

fn spawn_file_staple_refresh(
    tasks: &mut JoinSet<()>,
    config: &Config,
    shutdown: &CancellationToken,
) {
    let mut setups = Vec::new();
    if let Some(tls) = &config.tls {
        setups.push(tls.clone());
    }
    for extra in &config.others {
        if let Some(tls) = &extra.tls {
            setups.push(tls.clone());
        }
    }
    for spec in &config.stream.specs {
        if let Some(tls) = &spec.tls {
            setups.push(tls.clone());
        }
    }
    for setup in setups {
        if setup.staples.is_empty() {
            continue;
        }
        let stop = shutdown.clone();
        tasks.spawn(async move {
            crate::tls::run_staple_refresh(setup, stop).await;
        });
    }
}
