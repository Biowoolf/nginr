//! Периодический снимок внутренних счётчиков в журнал через tracing.
//!
//! Включается переменной окружения `NGINR_METRICS_INTERVAL_MS`: целое число
//! миллисекунд от 1000 до 600000. Не задана, пустая или 0 — выключено.
//! Снимок — одна JSON-строка в событии с target `metrics`; адресов, ключей
//! кэша, заголовков и пользовательских данных в нём нет.
//!
//! Дополнительно можно поднять отдельный HTTP-эндпоинт: `NGINR_METRICS_LISTEN`
//! (адрес вида `127.0.0.1:9100`) и необязательный bearer-токен
//! `NGINR_METRICS_TOKEN`. Без токена эндпоинт разрешён только на loopback.
//! Он отдаёт тот же JSON по `GET /metrics`, текст Prometheus 0.0.4 по
//! `GET /metrics/prometheus` и `GET /healthz`.

use std::sync::Arc;
use std::time::Duration;

use tokio_util::sync::CancellationToken;

use crate::config::Config;
use crate::extra::Live;

mod config;
mod endpoint;
mod prometheus;
mod snapshot;
#[cfg(test)]
mod tests;

#[allow(unused_imports)]
pub(crate) use config::{
    endpoint_from_env, interval_from_env, parse_endpoint, parse_interval_ms, EndpointConfig,
    MAX_METRICS_INTERVAL_MS, METRICS_INTERVAL_ENV, METRICS_LISTEN_ENV, METRICS_TOKEN_ENV,
    MIN_METRICS_INTERVAL_MS,
};
pub(crate) use endpoint::{bind_endpoint, run_endpoint};
#[allow(unused_imports)]
pub(crate) use prometheus::{prometheus_text, PROMETHEUS_CONTENT_TYPE};
#[cfg(test)]
pub(crate) use snapshot::histogram_snapshot;
#[allow(unused_imports)]
pub(crate) use snapshot::{
    observe_duration, observe_http_response, observe_micros, observe_ms, snapshot_json,
    HistogramKind, PhaseTimer, HISTOGRAM_NAMES,
};

fn emit(live: &Live, config: &Config) {
    if !tracing::enabled!(target: "metrics", tracing::Level::INFO) {
        return;
    }
    let json = snapshot_json(live, config);
    tracing::info!(target: "metrics", metrics = %json, "metrics");
}

/// Фоновая задача: первый снимок сразу, затем каждый интервал; при отмене —
/// один финальный снимок и выход. Пропущенные тики не догоняются.
pub(crate) async fn run_periodic(
    interval: Duration,
    live: Arc<Live>,
    config: Config,
    shutdown: CancellationToken,
) {
    let mut ticker = tokio::time::interval(interval);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            _ = ticker.tick() => emit(&live, &config),
        }
    }
    emit(&live, &config);
}
