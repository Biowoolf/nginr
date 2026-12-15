#![forbid(unsafe_code)]

use std::env;
use std::process::ExitCode;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer as _;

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

    // stdout-tracing остаётся как был; error_log-layer дополнительно пишет
    // события не ниже настроенного порога в nginx-style error_log.
    let error_log_layer = config.error_log_layer();
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::registry()
        .with(error_log_layer)
        .with(
            tracing_subscriber::fmt::layer()
                .with_writer(std::io::stdout)
                .with_filter(filter),
        )
        .init();

    // P0-04: принятые compatibility-hint директивы не должны быть молчаливыми.
    warn_compat(&config.warnings);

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

/// Вывести предупреждения о принятых no-op compatibility hints (P0-04) с
/// target `compat`. Вызывается только после инициализации tracing.
fn warn_compat(warnings: &[String]) {
    for warning in warnings {
        tracing::warn!(target: "compat", "{warning}");
    }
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

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex, MutexGuard};

    use super::warn_compat;

    #[derive(Clone, Default)]
    struct Capture(Arc<Mutex<Vec<u8>>>);

    struct CaptureWriter<'a>(MutexGuard<'a, Vec<u8>>);

    impl io::Write for CaptureWriter<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
        type Writer = CaptureWriter<'a>;

        fn make_writer(&'a self) -> Self::Writer {
            CaptureWriter(self.0.lock().unwrap())
        }
    }

    #[test]
    fn compat_warnings_are_warn_level_with_compat_target() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            warn_compat(&[
                "директива sendfile принята как compatibility hint и не меняет поведение (no-op)"
                    .to_string(),
            ]);
        });
        let text = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
        assert!(text.contains("WARN"), "{text}");
        assert!(text.contains("compat:"), "{text}");
        assert!(text.contains("sendfile"), "{text}");
        assert!(text.contains("compatibility hint"), "{text}");
    }

    #[test]
    fn no_warnings_produce_no_output() {
        let capture = Capture::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(capture.clone())
            .with_ansi(false)
            .with_max_level(tracing::Level::WARN)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            warn_compat(&[]);
        });
        assert!(capture.0.lock().unwrap().is_empty());
    }
}
