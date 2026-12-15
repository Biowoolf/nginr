#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> ExitCode {
    // Путь к файлу конфига, не решение о доступе.
    let mut args = env::args(); // nosemgrep: rust.lang.security.args.args
    let _bin = args.next();
    let path = match (args.next(), args.next()) {
        (Some(path), None) => path,
        _ => {
            eprintln!("использование: nginr <конфиг>");
            return ExitCode::from(1);
        }
    };
    let config = match nginr::load(&path) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("{err}");
            return ExitCode::from(1);
        }
    };

    tracing_subscriber::fmt()
        .with_writer(std::io::stdout)
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    // Читает NGINR_TRACE_* и при NGINR_TRACE_SAMPLE_PERCENT > 0 запускает
    // экспортёр в текущем Tokio runtime. По умолчанию — no-op.
    nginr::trace::init();
    let server = match nginr::Server::bind(config).await {
        Ok(server) => server,
        Err(err) => {
            tracing::error!("{err}");
            let _ = nginr::trace::shutdown(Duration::from_secs(2)).await;
            return ExitCode::from(1);
        }
    };

    let shutdown = CancellationToken::new();
    let signal_shutdown = shutdown.clone();
    tokio::spawn(async move {
        wait_for_stop().await;
        signal_shutdown.cancel();
    });

    let served = server.serve(shutdown).await;
    // Штатная остановка: закрыть очередь и дождаться отправки накопленных
    // трейсов, но не дольше двух секунд.
    let _ = nginr::trace::shutdown(Duration::from_secs(2)).await;
    if let Err(err) = served {
        tracing::error!("{err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

async fn wait_for_stop() {
    let ctrl_c = tokio::signal::ctrl_c();
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut terminate = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(err) => {
                tracing::error!("SIGTERM недоступен: {err}");
                let _ = ctrl_c.await;
                return;
            }
        };
        tokio::select! {
            result = ctrl_c => {
                if let Err(err) = result {
                    tracing::error!("Ctrl+C недоступен: {err}");
                }
            }
            _ = terminate.recv() => {}
        }
    }
    #[cfg(not(unix))]
    {
        if let Err(err) = ctrl_c.await {
            tracing::error!("Ctrl+C недоступен: {err}");
        }
    }
}
