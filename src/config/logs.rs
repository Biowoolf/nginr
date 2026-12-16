use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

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
    /// `access_log buffer=...` этого пути. nginx хранит буфер в общем
    /// `ngx_open_file_t`, поэтому несколько `access_log` на один файл
    /// делят его и обязаны иметь одинаковые buffer/flush/gzip.
    access_buffer: Mutex<Option<AccessLogBuffer>>,
}

struct AccessLogBuffer {
    data: Vec<u8>,
    capacity: usize,
    flush: Option<Duration>,
    gzip: Option<u32>,
    /// Эпоха запланированного таймера; `None` — таймера нет.
    timer: Option<u64>,
    next_timer: u64,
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
            access_buffer: Mutex::new(None),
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

    /// Включить буферизацию access-лога на этом пути. Повторное объявление с
    /// теми же параметрами допустимо (как в nginx), с другими — ошибка.
    pub fn configure_access_buffer(
        &self,
        capacity: usize,
        flush: Option<Duration>,
        gzip: Option<u32>,
    ) -> Result<(), ()> {
        if capacity == 0 {
            return Err(());
        }
        let mut slot = self
            .access_buffer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(existing) = slot.as_ref() {
            let same =
                existing.capacity == capacity && existing.flush == flush && existing.gzip == gzip;
            return if same { Ok(()) } else { Err(()) };
        }
        *slot = Some(AccessLogBuffer {
            data: Vec::new(),
            capacity,
            flush,
            gzip,
            timer: None,
            next_timer: 0,
        });
        Ok(())
    }

    /// Дописать готовую строку access-лога. При настроенном буфере строка
    /// ждёт в памяти до переполнения/таймера/остановки; без буфера пишется
    /// сразу. Строка попадает в файл целиком под общей блокировкой.
    pub fn write_access_line(self: &Arc<Self>, line: &str) {
        let mut data = Vec::with_capacity(line.len() + 1);
        data.extend_from_slice(line.as_bytes());
        data.push(b'\n');
        let mut slot = self
            .access_buffer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some(buffer) = slot.as_mut() else {
            drop(slot);
            self.write_access_raw(&data, None);
            return;
        };
        if buffer.data.len().saturating_add(data.len()) > buffer.capacity {
            self.flush_access_buffer(buffer);
        }
        if data.len() <= buffer.capacity {
            if buffer.data.is_empty() {
                if let Some(interval) = buffer.flush {
                    let epoch = buffer.next_timer;
                    buffer.next_timer = buffer.next_timer.wrapping_add(1);
                    buffer.timer = Some(epoch);
                    schedule_access_flush(Arc::downgrade(self), interval, epoch);
                }
            }
            buffer.data.extend_from_slice(&data);
            return;
        }
        // Строка больше буфера: nginx снимает таймер и пишет её напрямую.
        buffer.timer = None;
        let gzip = buffer.gzip;
        drop(slot);
        self.write_access_raw(&data, gzip);
    }

    /// Принудительно сбросить накопленный буфер access-лога. Вызывается при
    /// штатной остановке сервера; без буфера — no-op.
    pub fn flush_access(&self) {
        let mut slot = self
            .access_buffer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(buffer) = slot.as_mut() {
            buffer.timer = None;
            self.flush_access_buffer(buffer);
        }
    }

    fn flush_access_epoch(&self, epoch: u64) {
        let mut slot = self
            .access_buffer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        let Some(buffer) = slot.as_mut() else {
            return;
        };
        if buffer.timer != Some(epoch) {
            return;
        }
        buffer.timer = None;
        self.flush_access_buffer(buffer);
    }

    fn flush_access_buffer(&self, buffer: &mut AccessLogBuffer) {
        if buffer.data.is_empty() {
            return;
        }
        let mut pending = std::mem::take(&mut buffer.data);
        self.write_access_raw(&pending, buffer.gzip);
        pending.clear();
        buffer.data = pending;
    }

    fn write_access_raw(&self, data: &[u8], gzip: Option<u32>) {
        let compressed;
        let payload: &[u8] = match gzip {
            Some(level) => {
                let mut encoder =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::new(level));
                if let Err(err) = encoder.write_all(data) {
                    eprintln!(
                        "сжатие access-лога {} не удалось: {err}",
                        self.path.display()
                    );
                    return;
                }
                compressed = match encoder.finish() {
                    Ok(bytes) => bytes,
                    Err(err) => {
                        eprintln!(
                            "сжатие access-лога {} не удалось: {err}",
                            self.path.display()
                        );
                        return;
                    }
                };
                &compressed
            }
            None => data,
        };
        let result = {
            let mut file = self
                .file
                .lock()
                .unwrap_or_else(|poison| poison.into_inner());
            file.write_all(payload)
        };
        if let Err(err) = result {
            eprintln!("запись в {} не удалась: {err}", self.path.display());
        }
    }
}

impl Drop for LogFile {
    fn drop(&mut self) {
        let mut slot = self
            .access_buffer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if let Some(buffer) = slot.as_mut() {
            buffer.timer = None;
            self.flush_access_buffer(buffer);
        }
    }
}

/// Таймер `flush=` как в nginx: срабатывает один раз, не продлевается каждой
/// строкой и переустанавливается после сброса/переполнения буфера. В
/// Tokio-задаче используется таймер runtime, вне него — обычный поток.
fn schedule_access_flush(file: Weak<LogFile>, interval: Duration, epoch: u64) {
    let run = move || {
        if let Some(file) = file.upgrade() {
            file.flush_access_epoch(epoch);
        }
    };
    if let Ok(handle) = tokio::runtime::Handle::try_current() {
        handle.spawn(async move {
            tokio::time::sleep(interval).await;
            run();
        });
    } else {
        let _ = std::thread::Builder::new()
            .name("nginr-access-log-flush".to_string())
            .spawn(move || {
                std::thread::sleep(interval);
                run();
            });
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
    /// `if=condition`: пустое значение или ровно `0` подавляет запись.
    pub condition: Option<crate::vars::Template>,
}

impl AccessLogSink {
    fn with_request<R>(
        &self,
        log: &crate::vars::LogSnapshot,
        access: &crate::vars::AccessValues,
        f: impl FnOnce(&mut crate::vars::Req<'_>) -> R,
    ) -> R {
        let render = || {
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
            f(&mut req)
        };
        // `$proxy_protocol_*` вычисляются из task-local текущего TCP-соединения.
        // Снимок мог быть создан в H2-задаче и отрисован позже уже в задаче
        // hyper, поэтому для лог-фазы выставляем сохранённые данные заново.
        match log.proxy {
            Some(info) => crate::server::proxy_protocol::sync_scope(info, render),
            None => render(),
        }
    }

    /// Отрисовать и записать одну строку по итоговому снимку запроса.
    pub fn write(&self, log: &crate::vars::LogSnapshot, access: &crate::vars::AccessValues) {
        if let Some(condition) = &self.condition {
            let pass = self
                .with_request(log, access, |req| req.expand(condition).ok())
                .is_some_and(|value| !value.is_empty() && value != "0");
            if !pass {
                return;
            }
        }
        let line = self.with_request(log, access, |req| {
            req.expand_log(&self.format.template, self.format.escape)
                .ok()
        });
        let Some(line) = line else {
            return;
        };
        self.file.write_access_line(&line);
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

impl Config {
    /// Сбросить все накопленные буферы `access_log`. Вызывается после
    /// штатной остановки сервера; оставшиеся без сервера `LogFile`
    /// сбрасываются в `Drop`.
    pub fn flush_access_logs(&self) {
        fn flush_site(site: &crate::config::Site) {
            for sink in &site.reply.access_logs {
                sink.file.flush_access();
            }
            for location in &site.locations {
                for sink in &location.reply.access_logs {
                    sink.file.flush_access();
                }
            }
        }
        for site in &self.sites {
            flush_site(site);
        }
        for endpoint in &self.others {
            for site in &endpoint.sites {
                flush_site(site);
            }
        }
    }
}
