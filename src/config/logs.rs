use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use super::Config;

/// Уровень nginx error_log. `Debug` — самый подробный, `Emerg` — самый важный.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LogLevel {
    Debug,
    Info,
    Notice,
    Warn,
    Error,
    Crit,
    Alert,
    Emerg,
}

impl LogLevel {
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "debug" => Self::Debug,
            "info" => Self::Info,
            "notice" => Self::Notice,
            "warn" | "warning" => Self::Warn,
            "error" => Self::Error,
            "crit" => Self::Crit,
            "alert" => Self::Alert,
            "emerg" => Self::Emerg,
            _ => return None,
        })
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Debug => "debug",
            Self::Info => "info",
            Self::Notice => "notice",
            Self::Warn => "warn",
            Self::Error => "error",
            Self::Crit => "crit",
            Self::Alert => "alert",
            Self::Emerg => "emerg",
        }
    }
}

/// Общий append-обработчик файла журнала: один `File` на путь, запись под
/// `Mutex` целой строкой. Файл открывается в режиме добавления при разборе
/// конфига; каталоги не создаются.
pub struct LogFile {
    path: PathBuf,
    file: Mutex<std::fs::File>,
}

impl std::fmt::Debug for LogFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("LogFile")
            .field("path", &self.path)
            .finish()
    }
}

impl LogFile {
    pub fn open(path: &Path) -> std::io::Result<Arc<Self>> {
        let file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)?;
        Ok(Arc::new(Self {
            path: path.to_path_buf(),
            file: Mutex::new(file),
        }))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Дописать строку с `\n`. Ошибка записи не роняет сервер: сообщение
    /// уходит в stderr (tracing-приёмник не задействуется, чтобы не зациклиться).
    pub fn write_line(&self, line: &str) {
        let mut data = Vec::with_capacity(line.len() + 1);
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        let result = {
            let mut file = self
                .file
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            file.write_all(&data)
        };
        if let Err(err) = result {
            eprintln!("запись в {} не удалась: {err}", self.path.display());
        }
    }
}

#[derive(Debug, Clone)]
pub enum ErrorLogTarget {
    Off,
    Stderr,
    File(Arc<LogFile>),
}

/// nginx-совместимый error_log: цель, минимальный уровень и формат строки.
#[derive(Debug, Clone)]
pub struct ErrorLog {
    pub target: ErrorLogTarget,
    pub level: LogLevel,
}

impl ErrorLog {
    pub fn off() -> Self {
        Self {
            target: ErrorLogTarget::Off,
            level: LogLevel::Error,
        }
    }

    /// Записать сообщение, если его уровень не ниже настроенного порога.
    pub fn write(&self, level: LogLevel, message: &str) {
        if level < self.level {
            return;
        }
        let line = format!(
            "{} [{}] {}#0: {}",
            error_timestamp(),
            level.as_str(),
            std::process::id(),
            message
        );
        match &self.target {
            ErrorLogTarget::Off => {}
            ErrorLogTarget::Stderr => eprintln!("{line}"),
            ErrorLogTarget::File(file) => file.write_line(&line),
        }
    }
}

fn error_timestamp() -> String {
    let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
    format!(
        "{:04}/{:02}/{:02} {:02}:{:02}:{:02}",
        now.year(),
        u8::from(now.month()),
        now.day(),
        now.hour(),
        now.minute(),
        now.second()
    )
}

/// Встроенный формат `combined` (nginx).
pub const COMBINED_LOG_FORMAT: &str = "$remote_addr - $remote_user [$time_local] \"$request\" $status $body_bytes_sent \"$http_referer\" \"$http_user_agent\"";

/// Описание пользовательского `log_format` (или встроенного `combined`).
#[derive(Debug, Clone)]
pub struct LogFormat {
    pub name: String,
    pub template: crate::vars::Template,
    pub escape: crate::vars::LogEscape,
}

/// Куда и в каком формате пишется строка access-лога.
#[derive(Debug, Clone)]
pub struct AccessLogSink {
    pub path: PathBuf,
    pub format: Arc<LogFormat>,
    pub file: Arc<LogFile>,
}

impl AccessLogSink {
    /// Отрисовать и записать одну строку по итоговому снимку запроса.
    pub fn write(&self, log: &crate::vars::LogSnapshot, access: &crate::vars::AccessValues) {
        let render = || -> Option<String> {
            let mut req = crate::vars::Req::from_parts(
                log.parts.clone(),
                log.headers.clone(),
                &log.http_vars,
            );
            req.set_access(access.clone());
            req.set_secure(log.secure.clone());
            req.set_fastcgi(log.fastcgi.clone());
            req.set_extra(&log.extra);
            req.bind("upstream_cache_status", log.upstream_cache_status.clone());
            for (name, value) in &log.auth_vars {
                req.bind(name, value.clone());
            }
            req.expand_log(&self.format.template, self.format.escape)
                .ok()
        };
        // `$proxy_protocol_*` вычисляются из task-local текущего TCP-соединения.
        // Снимок мог быть создан в H2-задаче и отрисован позже уже в задаче
        // hyper, поэтому для лог-фазы выставляем сохранённые данные заново.
        let line = match log.proxy {
            Some(info) => crate::server::proxy_protocol::sync_scope(info, render),
            None => render(),
        };
        let Some(line) = line else {
            return;
        };
        self.file.write_line(&line);
    }
}

tokio::task_local! {
    /// error_log, выбранный для текущего HTTP-запроса (location/server/http).
    static REQUEST_ERROR_LOG: Option<ErrorLog>;
}

/// Выполнить future с выбранным error_log для tracing-событий этой задачи.
pub(crate) async fn with_request_error_log<F: std::future::Future>(
    sink: Option<ErrorLog>,
    future: F,
) -> F::Output {
    REQUEST_ERROR_LOG.scope(sink, future).await
}

fn current_error_log() -> Option<ErrorLog> {
    REQUEST_ERROR_LOG
        .try_with(|sink| sink.clone())
        .ok()
        .flatten()
}

/// Слой tracing, дублирующий события в настроенный error_log (nginx-формат).
/// События с target `access` исключены: это отдельный access-лоток, не nginx
/// error_log. Если для задачи запроса выбран error_log, используется он, иначе
/// глобальный (main/http).
pub struct ErrorLogLayer {
    fallback: Option<ErrorLog>,
    /// Самый подробный порог среди всех error_log конфига. Нужен для
    /// `enabled`: без него слой включил бы все trace-события процесса.
    active: Option<LogLevel>,
}

#[derive(Default)]
struct EventFields {
    message: String,
    extra: Vec<String>,
}

impl tracing::field::Visit for EventFields {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        } else {
            self.extra.push(format!("{}={value}", field.name()));
        }
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        } else {
            self.extra.push(format!("{}={value:?}", field.name()));
        }
    }
}

fn tracing_level(level: &tracing::Level) -> LogLevel {
    match *level {
        tracing::Level::TRACE | tracing::Level::DEBUG => LogLevel::Debug,
        tracing::Level::INFO => LogLevel::Info,
        tracing::Level::WARN => LogLevel::Warn,
        tracing::Level::ERROR => LogLevel::Error,
    }
}

impl<S> tracing_subscriber::Layer<S> for ErrorLogLayer
where
    S: tracing::Subscriber,
{
    fn enabled(
        &self,
        metadata: &tracing::Metadata<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) -> bool {
        if metadata.target() == "access" {
            return false;
        }
        let Some(threshold) = self.active else {
            return false;
        };
        tracing_level(metadata.level()) >= threshold
    }

    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _context: tracing_subscriber::layer::Context<'_, S>,
    ) {
        if event.metadata().target() == "access" {
            return;
        }
        let Some(sink) = current_error_log().or_else(|| self.fallback.clone()) else {
            return;
        };
        let level = tracing_level(event.metadata().level());
        if level < sink.level {
            return;
        }
        let mut fields = EventFields::default();
        event.record(&mut fields);
        let message = if fields.extra.is_empty() {
            fields.message
        } else if fields.message.is_empty() {
            fields.extra.join(" ")
        } else {
            format!("{} {}", fields.message, fields.extra.join(" "))
        };
        sink.write(level, &message);
    }
}

impl Config {
    /// Слой tracing для mirror-записи в nginx-style error_log. Возвращается
    /// непрозрачный тип, чтобы main мог подключить слой без доступа к
    /// внутренним модулям крейта.
    pub fn error_log_layer(
        &self,
    ) -> impl tracing_subscriber::Layer<tracing_subscriber::Registry> + Send + Sync + 'static {
        let mut active: Option<LogLevel> = None;
        let mut consider = |sink: &Option<ErrorLog>| {
            if let Some(log) = sink {
                if !matches!(log.target, ErrorLogTarget::Off) {
                    active = Some(active.map_or(log.level, |current| current.min(log.level)));
                }
            }
        };
        consider(&self.error_log);
        for site in self.sites.iter().chain(
            self.others
                .iter()
                .flat_map(|endpoint| endpoint.sites.iter()),
        ) {
            consider(&site.reply.error_log);
            for location in &site.locations {
                consider(&location.reply.error_log);
            }
        }
        ErrorLogLayer {
            fallback: self.error_log.clone(),
            active,
        }
    }
}
