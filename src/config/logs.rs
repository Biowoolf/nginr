use std::io::Write as _;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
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
            "warn" => Self::Warn,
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
    Syslog(Arc<SyslogSink>),
}

/// Один приёмник контекста error_log: цель и её минимальный уровень.
#[derive(Debug, Clone)]
pub struct ErrorLogEntry {
    pub target: ErrorLogTarget,
    pub level: LogLevel,
}

/// Контекст nginx error_log: несколько целей на одном уровне конфигурации
/// (nginx 1.5.2+), каждая со своим порогом. Пустой список либо список из
/// `Off` ничего не пишет.
#[derive(Debug, Clone, Default)]
pub struct ErrorLog {
    entries: Vec<ErrorLogEntry>,
}

impl ErrorLog {
    pub fn single(target: ErrorLogTarget, level: LogLevel) -> Self {
        Self {
            entries: vec![ErrorLogEntry { target, level }],
        }
    }

    pub fn off() -> Self {
        Self::single(ErrorLogTarget::Off, LogLevel::Error)
    }

    pub fn entries(&self) -> &[ErrorLogEntry] {
        &self.entries
    }

    /// Есть ли в контексте приёмник, пропускающий сообщение этого уровня.
    pub fn accepts(&self, level: LogLevel) -> bool {
        self.entries
            .iter()
            .any(|entry| !matches!(entry.target, ErrorLogTarget::Off) && level >= entry.level)
    }

    /// Самый подробный порог среди активных целей (нужен tracing-слою).
    pub fn min_level(&self) -> Option<LogLevel> {
        self.entries
            .iter()
            .filter(|entry| !matches!(entry.target, ErrorLogTarget::Off))
            .map(|entry| entry.level)
            .min()
    }

    /// Все цели контекста уже выключены через `off`.
    pub(crate) fn only_off(&self) -> bool {
        !self.entries.is_empty()
            && self
                .entries
                .iter()
                .all(|entry| matches!(entry.target, ErrorLogTarget::Off))
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    pub(crate) fn push(&mut self, target: ErrorLogTarget, level: LogLevel) {
        self.entries.push(ErrorLogEntry { target, level });
    }

    /// Записать сообщение, если его уровень не ниже настроенного порога.
    pub fn write(&self, level: LogLevel, message: &str) {
        if !self.accepts(level) {
            return;
        }
        let line = format!(
            "{} [{}] {}#0: {}",
            error_timestamp(),
            level.as_str(),
            std::process::id(),
            escape_log_message(message)
        );
        for entry in &self.entries {
            if level < entry.level {
                continue;
            }
            match &entry.target {
                ErrorLogTarget::Off => {}
                ErrorLogTarget::Stderr => eprintln!("{line}"),
                ErrorLogTarget::File(file) => file.write_line(&line),
                ErrorLogTarget::Syslog(sink) => sink.send_error(level, &line),
            }
        }
    }
}

fn escape_log_message(message: &str) -> String {
    if !message.bytes().any(|byte| byte == b'\r' || byte == b'\n') {
        return message.to_string();
    }
    let mut escaped = String::with_capacity(message.len());
    for ch in message.chars() {
        match ch {
            '\r' => escaped.push_str("\\r"),
            '\n' => escaped.push_str("\\n"),
            ch => escaped.push(ch),
        }
    }
    escaped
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

/// Список facility nginx (`ngx_syslog.c`): индекс в массиве — код facility
/// по RFC 3164. `intern` — это RFC-шный `syslog`, `cron` — RFC-шный `clock2`.
pub const SYSLOG_FACILITIES: [&str; 24] = [
    "kern", "user", "mail", "daemon", "auth", "intern", "lpr", "news", "uucp", "clock", "authpriv",
    "ftp", "ntp", "audit", "alert", "cron", "local0", "local1", "local2", "local3", "local4",
    "local5", "local6", "local7",
];

/// Уровни severity в nginx-написании (`error`/`warn`, не `err`/`warning`).
pub const SYSLOG_SEVERITIES: [&str; 8] = [
    "emerg", "alert", "crit", "error", "warn", "notice", "info", "debug",
];

pub fn syslog_facility(name: &str) -> Option<u8> {
    SYSLOG_FACILITIES
        .iter()
        .position(|facility| *facility == name)
        .and_then(|index| u8::try_from(index).ok())
}

pub fn syslog_severity(name: &str) -> Option<u8> {
    SYSLOG_SEVERITIES
        .iter()
        .position(|severity| *severity == name)
        .and_then(|index| u8::try_from(index).ok())
}

/// Адрес syslog-пира. nginx работает только с датаграммами: UDP для
/// `host:port` и `SOCK_DGRAM` для `unix:/path` (никакого TCP/RFC 6587).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SyslogServer {
    Inet(SocketAddr),
    #[cfg(unix)]
    Unix(PathBuf),
}

impl std::fmt::Display for SyslogServer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Inet(address) => write!(formatter, "{address}"),
            #[cfg(unix)]
            Self::Unix(path) => write!(formatter, "unix:{}", path.display()),
        }
    }
}

impl SyslogServer {
    /// Разбор `server=` по правилам `ngx_parse_url` (default_port=514).
    /// Имя хоста разрешается один раз здесь, при загрузке конфига; берётся
    /// первый адрес, как в nginx. Ошибки — короткие причины nginx.
    pub fn parse(text: &str) -> Result<Self, String> {
        if text
            .as_bytes()
            .get(..5)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"unix:"))
        {
            let path = &text[5..];
            if path.is_empty() {
                return Err("no path in the unix domain socket".to_string());
            }
            #[cfg(unix)]
            {
                // nginx сравнивает длину с sizeof(sun_path) уже с учётом NUL.
                if path.len() >= 108 {
                    return Err("too long path in the unix domain socket".to_string());
                }
                return Ok(Self::Unix(PathBuf::from(path)));
            }
            #[cfg(not(unix))]
            {
                return Err(
                    "the unix domain sockets are not supported on this platform".to_string()
                );
            }
        }
        if text.is_empty() {
            return Err("no host".to_string());
        }
        if let Some(rest) = text.strip_prefix('[') {
            let Some((host, after)) = rest.split_once(']') else {
                return Err("invalid host".to_string());
            };
            if host.is_empty() {
                return Err("no host".to_string());
            }
            let address = host
                .parse::<std::net::Ipv6Addr>()
                .map_err(|_| "invalid IPv6 address".to_string())?;
            let port = if after.is_empty() {
                514
            } else if let Some(port) = after.strip_prefix(':') {
                parse_syslog_port(port)?
            } else {
                return Err("invalid host".to_string());
            };
            return Ok(Self::Inet(SocketAddr::from((address, port))));
        }
        if text.contains('/') || text.contains('?') {
            return Err("invalid host".to_string());
        }
        let (host, port) = match text.split_once(':') {
            Some((host, port)) => (host, parse_syslog_port(port)?),
            None => (text, 514),
        };
        if host.is_empty() {
            return Err("no host".to_string());
        }
        if let Ok(address) = host.parse::<std::net::Ipv4Addr>() {
            return Ok(Self::Inet(SocketAddr::from((address, port))));
        }
        let resolved = (host, port)
            .to_socket_addrs()
            .map_err(|err| format!("host not found: {err}"))?;
        // nginx берёт первый адрес из getaddrinfo.
        resolved
            .into_iter()
            .next()
            .map(Self::Inet)
            .ok_or_else(|| "host not found".to_string())
    }
}

fn parse_syslog_port(text: &str) -> Result<u16, String> {
    if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err("invalid port".to_string());
    }
    match text.parse::<u32>() {
        Ok(port) if (1..=65535).contains(&port) => Ok(port as u16),
        _ => Err("invalid port".to_string()),
    }
}

enum SyslogSocket {
    Inet(UdpSocket),
    #[cfg(unix)]
    Unix(std::os::unix::net::UnixDatagram),
}

impl SyslogSocket {
    fn connect(server: &SyslogServer) -> std::io::Result<Self> {
        match server {
            SyslogServer::Inet(address) => {
                let bind: SocketAddr = if address.is_ipv4() {
                    SocketAddr::from(([0, 0, 0, 0], 0))
                } else {
                    SocketAddr::from(([0u16, 0, 0, 0, 0, 0, 0, 0], 0))
                };
                let socket = UdpSocket::bind(bind)?;
                socket.set_nonblocking(true)?;
                socket.connect(address)?;
                Ok(Self::Inet(socket))
            }
            #[cfg(unix)]
            SyslogServer::Unix(path) => {
                let socket = std::os::unix::net::UnixDatagram::unbound()?;
                socket.set_nonblocking(true)?;
                socket.connect(path)?;
                Ok(Self::Unix(socket))
            }
        }
    }

    fn send(&self, payload: &[u8]) -> std::io::Result<usize> {
        match self {
            Self::Inet(socket) => socket.send(payload),
            #[cfg(unix)]
            Self::Unix(socket) => socket.send(payload),
        }
    }
}

/// Один syslog-пир access-лога: неизменяемые параметры из конфига и ленивое
/// неблокирующее датаграммное соединение (как `ngx_syslog_peer_t`).
pub struct SyslogSink {
    server: SyslogServer,
    facility: u8,
    severity: u8,
    tag: String,
    /// `None` для `nohostname`; иначе имя хоста, снятое при разборе конфига.
    hostname: Option<String>,
    socket: Mutex<Option<SyslogSocket>>,
}

impl std::fmt::Debug for SyslogSink {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SyslogSink")
            .field("server", &self.server)
            .field("facility", &self.facility)
            .field("severity", &self.severity)
            .field("tag", &self.tag)
            .field("hostname", &self.hostname)
            .finish()
    }
}

impl SyslogSink {
    pub fn new(
        server: SyslogServer,
        facility: u8,
        severity: u8,
        tag: String,
        nohostname: bool,
    ) -> Self {
        Self {
            server,
            facility,
            severity,
            tag,
            hostname: if nohostname {
                None
            } else {
                Some(system_hostname())
            },
            socket: Mutex::new(None),
        }
    }

    pub fn server(&self) -> &SyslogServer {
        &self.server
    }

    pub fn facility(&self) -> u8 {
        self.facility
    }

    pub fn severity(&self) -> u8 {
        self.severity
    }

    pub fn tag(&self) -> &str {
        &self.tag
    }

    /// Имя хоста в заголовке; `None` — включён `nohostname`.
    pub fn hostname(&self) -> Option<&str> {
        self.hostname.as_deref()
    }

    /// PRI = facility * 8 + severity.
    pub fn priority(&self) -> u8 {
        self.facility
            .saturating_mul(8)
            .saturating_add(self.severity)
    }

    /// Собрать RFC 3164-датаграмму nginx: `<PRI>Mmm dd hh:mm:ss host tag: msg`.
    /// День дополнен пробелом, месяц английский, время локальное. Строка
    /// access-лога идёт без завершающего `\n` (nginx его не добавляет).
    pub fn render(&self, now: time::OffsetDateTime, message: &str) -> String {
        self.render_with_severity(now, self.severity, message)
    }

    fn render_with_severity(
        &self,
        now: time::OffsetDateTime,
        severity: u8,
        message: &str,
    ) -> String {
        const MONTHS: [&str; 12] = [
            "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
        ];
        use std::fmt::Write as _;
        let mut line = String::with_capacity(
            48 + self.hostname.as_ref().map_or(0, String::len) + self.tag.len() + message.len(),
        );
        let month = usize::from(u8::from(now.month())).saturating_sub(1);
        let priority = self.facility.saturating_mul(8).saturating_add(severity);
        let _ = write!(
            line,
            "<{}>{} {:2} {:02}:{:02}:{:02} ",
            priority,
            MONTHS[month.min(MONTHS.len() - 1)],
            now.day(),
            now.hour(),
            now.minute(),
            now.second()
        );
        if let Some(hostname) = &self.hostname {
            line.push_str(hostname);
            line.push(' ');
        }
        line.push_str(&self.tag);
        line.push_str(": ");
        line.push_str(&escape_log_message(message));
        line
    }

    /// Отправить одну готовую строку access-лога. Вызывается в лог-фазе
    /// запроса: только неблокирующий `send` по уже разрешённому адресу,
    /// никаких DNS/connect-ожиданий. Ошибка доставки не влияет на запрос:
    /// пишется в stderr, сокет закрывается для переподключения на следующей
    /// строке (как `ngx_syslog_send`; кроме NGX_AGAIN/`WouldBlock`).
    pub fn send(&self, message: &str) {
        let now =
            time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        self.send_payload(self.render(now, message));
    }

    /// error_log: nginx не использует настроенный `severity=` для ошибок, а
    /// берёт severity из уровня сообщения (`ngx_syslog_writer`: level - 1).
    fn send_error(&self, level: LogLevel, message: &str) {
        let now =
            time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        let severity = match level {
            LogLevel::Emerg => 0,
            LogLevel::Alert => 1,
            LogLevel::Crit => 2,
            LogLevel::Error => 3,
            LogLevel::Warn => 4,
            LogLevel::Notice => 5,
            LogLevel::Info => 6,
            LogLevel::Debug => 7,
        };
        self.send_payload(self.render_with_severity(now, severity, message));
    }

    fn send_payload(&self, payload: String) {
        let mut slot = self
            .socket
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if slot.is_none() {
            match SyslogSocket::connect(&self.server) {
                Ok(socket) => *slot = Some(socket),
                Err(err) => {
                    eprintln!("syslog {}: connect не удался: {err}", self.server);
                    return;
                }
            }
        }
        let Some(socket) = slot.as_ref() else {
            return;
        };
        let result = socket.send(payload.as_bytes());
        match result {
            Ok(written) if written == payload.len() => {}
            Ok(written) => {
                eprintln!(
                    "syslog {}: отправлено только {written} из {} байт",
                    self.server,
                    payload.len()
                );
            }
            Err(err) => {
                eprintln!("syslog {}: send не удался: {err}", self.server);
                // Как ngx_syslog_send: NGX_AGAIN (неблокирующий буфер полон)
                // оставляет сокет открытым, остальные ошибки — переподключение
                // на следующей строке.
                if err.kind() != std::io::ErrorKind::WouldBlock {
                    *slot = None;
                }
            }
        }
    }
}

/// Имя хоста, которое nginx кладёт в заголовок (`cycle->hostname` из
/// gethostname()). Без libc/unsafe: ядро Linux отдаёт его в /proc, Windows —
/// в COMPUTERNAME; fallback — localhost.
pub(crate) fn system_hostname() -> String {
    fn from_file(path: &str) -> Option<String> {
        std::fs::read_to_string(path)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    }
    fn from_env(name: &str) -> Option<String> {
        std::env::var(name)
            .ok()
            .map(|text| text.trim().to_string())
            .filter(|text| !text.is_empty())
    }
    from_file("/proc/sys/kernel/hostname")
        .or_else(|| from_env("HOSTNAME"))
        .or_else(|| from_env("COMPUTERNAME"))
        .or_else(|| from_file("/etc/hostname"))
        .unwrap_or_else(|| "localhost".to_string())
}

/// Куда пишется строка access-лога: файл (возможно с буфером/gzip) или syslog.
#[derive(Debug, Clone)]
pub enum AccessLogDestination {
    File { path: PathBuf, file: Arc<LogFile> },
    Syslog(Arc<SyslogSink>),
}

/// Куда и в каком формате пишется строка access-лога.
#[derive(Debug, Clone)]
pub struct AccessLogSink {
    pub format: Arc<LogFormat>,
    pub destination: AccessLogDestination,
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
        self.write_line(&line);
    }

    /// Записать уже отрисованную строку в выбранный приёмник. Общий путь для
    /// HTTP- и stream-логов: буфер/gzip/flush файла и syslog ведут себя
    /// одинаково.
    pub fn write_line(&self, line: &str) {
        match &self.destination {
            AccessLogDestination::File { file, .. } => file.write_access_line(line),
            AccessLogDestination::Syslog(sink) => sink.send(line),
        }
    }

    /// Файл-приёмник (для тестов/диагностики); у syslog его нет.
    pub fn file(&self) -> Option<&Arc<LogFile>> {
        match &self.destination {
            AccessLogDestination::File { file, .. } => Some(file),
            AccessLogDestination::Syslog(_) => None,
        }
    }

    pub fn path(&self) -> Option<&Path> {
        match &self.destination {
            AccessLogDestination::File { path, .. } => Some(path),
            AccessLogDestination::Syslog(_) => None,
        }
    }

    pub fn syslog(&self) -> Option<&Arc<SyslogSink>> {
        match &self.destination {
            AccessLogDestination::Syslog(sink) => Some(sink),
            AccessLogDestination::File { .. } => None,
        }
    }

    /// Сбросить буфер файлового приёмника; syslog отправляется сразу.
    pub fn flush(&self) {
        if let AccessLogDestination::File { file, .. } = &self.destination {
            file.flush_access();
        }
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
        if !sink.accepts(level) {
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
                if let Some(level) = log.min_level() {
                    active = Some(active.map_or(level, |current| current.min(level)));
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
                sink.flush();
            }
            for location in &site.locations {
                for sink in &location.reply.access_logs {
                    sink.flush();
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
        for spec in &self.stream.specs {
            for seat in &spec.seats {
                for sink in &seat.virt.access_logs {
                    sink.flush();
                }
            }
        }
    }
}
