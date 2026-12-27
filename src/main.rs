#![forbid(unsafe_code)]

mod cli;
#[cfg(windows)]
mod win_reload;

use std::env;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use tokio_util::sync::CancellationToken;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::Layer as _;

fn main() -> ExitCode {
    // Путь к файлу конфига, не решение о доступе. args_os не паникует на
    // не-Unicode путях (в отличие от env::args).
    let action = match cli::parse_args(env::args_os().skip(1)) {
        Ok(action) => action,
        Err(err) => return usage_error(&err),
    };

    match action {
        cli::Action::Help => write_stdout(cli::USAGE),
        cli::Action::Version => write_stdout(&format!("{}\n", cli::version_text())),
        cli::Action::PrintDefaultConfig => write_stdout(cli::DEFAULT_CONFIG),
        cli::Action::Test(path) => check_config(&path),
        cli::Action::SignalReload(path) => signal_reload(&path),
        cli::Action::Run(path) => run(path),
    }
}

fn usage_error(err: &cli::ArgsError) -> ExitCode {
    let mut stderr = io::stderr().lock();
    let _ = writeln!(stderr, "nginr: {err}\n\n{}", cli::USAGE);
    ExitCode::from(2)
}

fn write_stdout(text: &str) -> ExitCode {
    let mut stdout = io::stdout().lock();
    match stdout
        .write_all(text.as_bytes())
        .and_then(|()| stdout.flush())
    {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            let _ = writeln!(io::stderr().lock(), "nginr: ошибка вывода в stdout: {err}");
            ExitCode::from(1)
        }
    }
}

/// Проверяет конфигурацию тем же загрузчиком, что и запуск сервера, но не
/// создаёт Tokio runtime, не инициализирует tracing/trace и не вызывает bind.
fn check_config(path: &Path) -> ExitCode {
    match nginr::load(path) {
        Ok(config) => {
            for warning in &config.warnings {
                let _ = writeln!(io::stderr().lock(), "nginr: предупреждение: {warning}");
            }
            write_stdout(&format!(
                "nginr: конфигурация {} проверена успешно\n",
                path.display()
            ))
        }
        Err(err) => {
            let _ = writeln!(
                io::stderr().lock(),
                "nginr: проверка конфигурации {} не пройдена: {err}",
                path.display()
            );
            ExitCode::from(1)
        }
    }
}

fn run(path: PathBuf) -> ExitCode {
    let blocking_threads = std::thread::available_parallelism()
        .map(|n| n.get().saturating_mul(4).clamp(8, 64))
        .unwrap_or(32);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(blocking_threads)
        .build()
    {
        Ok(runtime) => runtime,
        Err(err) => {
            let _ = writeln!(
                io::stderr().lock(),
                "nginr: не удалось создать runtime: {err}"
            );
            return ExitCode::from(1);
        }
    };
    runtime.block_on(run_server(path))
}

async fn run_server(path: PathBuf) -> ExitCode {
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
    // nginx-профиль OTel: отдельный worker только при otel_exporter в конфиге.
    nginr::otel::init(&config.http_vars.otel);
    let pid_file = config.pid_file.clone();
    let server = match nginr::Server::bind(config).await {
        Ok(server) => server,
        Err(err) => {
            tracing::error!("{err}");
            let _ = nginr::trace::shutdown(Duration::from_secs(2)).await;
            nginr::otel::shutdown(Duration::from_secs(2)).await;
            return ExitCode::from(1);
        }
    };

    let wrote_pid = if let Some(path) = pid_file.as_ref() {
        match write_pid_file(path) {
            Ok(()) => true,
            Err(err) => {
                tracing::error!("не удалось записать pid-файл {}: {err}", path.display());
                let _ = std::fs::remove_file(path);
                let _ = nginr::trace::shutdown(Duration::from_secs(2)).await;
                nginr::otel::shutdown(Duration::from_secs(2)).await;
                return ExitCode::from(1);
            }
        }
    } else {
        false
    };

    let shutdown = CancellationToken::new();
    let signal_shutdown = shutdown.clone();
    tokio::spawn(async move {
        wait_for_stop().await;
        signal_shutdown.cancel();
    });

    #[cfg(unix)]
    {
        let reloader = server.clone();
        let reload_path = path.clone();
        tokio::spawn(async move {
            watch_reload(reloader, reload_path).await;
        });
    }
    #[cfg(windows)]
    start_windows_reload(server.clone(), path.clone());

    let served = server.serve(shutdown).await;
    if wrote_pid {
        if let Some(path) = pid_file.as_ref() {
            if let Err(err) = std::fs::remove_file(path) {
                tracing::warn!("не удалось удалить pid-файл {}: {err}", path.display());
            }
        }
    }
    // Штатная остановка: закрыть очередь и дождаться отправки накопленных
    // трейсов, но не дольше двух секунд.
    let _ = nginr::trace::shutdown(Duration::from_secs(2)).await;
    nginr::otel::shutdown(Duration::from_secs(2)).await;
    if let Err(err) = served {
        tracing::error!("{err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

fn write_pid_file(path: &Path) -> io::Result<()> {
    std::fs::write(path, format!("{}\n", std::process::id()))
}

/// Вывести предупреждения о принятых no-op compatibility hints (P0-04) с
/// target `compat`. Вызывается только после инициализации tracing.
fn warn_compat(warnings: &[String]) {
    for warning in warnings {
        tracing::warn!(target: "compat", "{warning}");
    }
}

#[cfg(windows)]
fn signal_reload(path: &Path) -> ExitCode {
    let name = match win_reload::event_name(path) {
        Ok(name) => name,
        Err(err) => {
            eprintln!(
                "nginr: не удалось определить событие reload для {}: {err}",
                path.display()
            );
            return ExitCode::from(1);
        }
    };
    if let Err(err) = win_reload::signal(&name) {
        eprintln!("nginr: процесс с этой конфигурацией не запущен: {err}");
        return ExitCode::from(1);
    }
    ExitCode::SUCCESS
}

#[cfg(not(windows))]
fn signal_reload(path: &Path) -> ExitCode {
    eprintln!(
        "nginr: -s reload доступен на Windows; на Unix процесс перечитывает конфигурацию по SIGHUP ({})",
        path.display()
    );
    ExitCode::from(1)
}

#[cfg(windows)]
fn start_windows_reload(server: nginr::Server, path: PathBuf) {
    let name = match win_reload::event_name(&path) {
        Ok(name) => name,
        Err(err) => {
            tracing::error!("reload Windows недоступен: {err}");
            return;
        }
    };
    let event = match win_reload::create(&name) {
        Ok(event) => event,
        Err(err) => {
            tracing::error!("событие reload не создано: {err}");
            return;
        }
    };
    let runtime = tokio::runtime::Handle::current();
    std::thread::spawn(move || watch_reload_windows(server, path, event, runtime));
}

#[cfg(windows)]
fn watch_reload_windows(
    server: nginr::Server,
    path: PathBuf,
    event: winsafe::guard::CloseHandleGuard<winsafe::HEVENT>,
    runtime: tokio::runtime::Handle,
) {
    loop {
        if let Err(err) = win_reload::wait(&event) {
            tracing::error!("ожидание reload: {err}");
            return;
        }
        if let Err(err) = runtime.block_on(server.reload_path(&path)) {
            tracing::error!("reload отклонён: {err}");
        }
    }
}

#[cfg(unix)]
async fn watch_reload(server: nginr::Server, path: PathBuf) {
    use tokio::signal::unix::{signal, SignalKind};
    let mut hangup = match signal(SignalKind::hangup()) {
        Ok(signal) => signal,
        Err(err) => {
            tracing::error!("SIGHUP недоступен: {err}");
            return;
        }
    };
    while hangup.recv().await.is_some() {
        match server.reload_path(&path).await {
            Ok(()) => {}
            Err(err) => tracing::error!("reload отклонён: {err}"),
        }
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

    #[test]
    fn pid_file_contains_decimal_pid_and_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nginr.pid");
        super::write_pid_file(&path).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert_eq!(text, format!("{}\n", std::process::id()));
        std::fs::remove_file(&path).unwrap();
        assert!(!path.exists());
    }
}
