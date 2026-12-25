//! Конфигурация сервера: публичная модель `Config`, ошибки загрузки и точки входа.
//!
//! Основной формат (`nginx.conf`) разбирает вложенный модуль `nginx_conf`,
//! устаревший TOML — `legacy`. Типы модели лежат в `model`, error/access-логи —
//! в `logs`; прежние пути `crate::config::*` сохранены реэкспортами.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

mod legacy;
mod logs;
mod model;
#[path = "../nginx_conf/mod.rs"]
mod nginx_conf;
#[cfg(test)]
mod tests;

#[cfg_attr(not(test), allow(unused_imports))]
pub use legacy::parse;
use legacy::{
    build_files, check_location_path, compile_regex, file_args, in_range, normalize_names,
    MAX_BODY_BYTES, MAX_CONNECTIONS, MAX_HEADER_BYTES, MAX_TIMEOUT_SECS, MIN_HEADER_BYTES,
    MIN_TIMEOUT_SECS,
};
#[allow(unused_imports)]
pub use logs::ErrorLogLayer;
pub use logs::{
    syslog_facility, syslog_severity, AccessLogDestination, AccessLogSink, ErrorLog,
    ErrorLogTarget, LogFile, LogFormat, LogLevel, SyslogServer, SyslogSink, COMBINED_LOG_FORMAT,
};
pub(crate) use logs::{system_hostname, with_request_error_log};
#[allow(unused_imports)]
pub use logs::{SYSLOG_FACILITIES, SYSLOG_SEVERITIES};
#[allow(unused_imports)]
pub use model::FALLBACK_CONTENT_TYPE;
pub use model::{
    AddHeader, BodyEdit, BodyJail, CharsetMap, ClientBody, ContentTypes, DisableSymlinks, Endpoint,
    Expires, FileBase, Files, Gzip, GzipStatic, Http2, Http3, HttpCore, IfModifiedSince, KeepAlive,
    Location, LocationKind, Reply, ReturnTo, ServerTokens, Site, SubFilter, TlsSetup, TryItem,
};

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// `worker_connections`: потолок соединений одного цикла accept.
    pub max_connections: u32,
    /// `worker_processes`: число циклов accept. По умолчанию 1.
    pub worker_processes: u32,
    pub max_header_bytes: u64,
    /// Предел размера входного тела клиента (`client_max_body_size`).
    pub max_body_bytes: u64,
    /// Отдельный предел буферизации/фильтрации тела ответа
    /// (gunzip, sub_filter, XSLT, image_filter). Не зависит от отключения
    /// лимита входного тела через `client_max_body_size 0`.
    pub max_response_body_bytes: u64,
    pub header_timeout: Duration,
    pub body_timeout: Duration,
    pub write_timeout: Duration,
    pub shutdown_timeout: Duration,
    pub sites: Vec<Site>,
    pub tls: Option<TlsSetup>,
    pub others: Vec<Endpoint>,
    pub challenges: crate::acme::ChallengeBoard,
    pub acme: Vec<crate::acme::Job>,
    pub zones: Arc<crate::access::Zones>,
    pub http_vars: Arc<crate::vars::HttpVars>,
    pub http2: Http2,
    pub http3: Http3,
    /// `listen ... proxy_protocol` первого (основного) HTTP listener'а.
    /// Для остальных слушающих флаг лежит в соответствующем `Endpoint`.
    pub proxy_protocol: bool,
    /// `listen ... backlog=` первого HTTP listener'а.
    pub listen_backlog: Option<u32>,
    /// `listen ... ipv6only=` первого HTTP listener'а.
    pub listen_ipv6only: Option<bool>,
    /// `listen ... reuseport` первого HTTP listener'а.
    pub listen_reuseport: bool,
    /// `listen ... rcvbuf=` первого HTTP listener'а.
    pub listen_rcvbuf: Option<usize>,
    /// `listen ... sndbuf=` первого HTTP listener'а.
    pub listen_sndbuf: Option<usize>,
    /// `listen ... so_keepalive=` первого HTTP listener'а.
    pub listen_so_keepalive: Option<KeepAlive>,
    /// `pid PATH`. `None` — файл не пишется.
    pub pid_file: Option<std::path::PathBuf>,
    pub serve_http: bool,
    pub stream: crate::stream::Runtime,
    pub mail: crate::mail::Runtime,
    /// Предупреждения времени загрузки конфига: принятые compatibility-hint
    /// директивы (`tcp_nopush`, `tcp_nodelay`, ...) и явные небезопасные
    /// настройки (`proxy_ssl_verify off`). main печатает их с target `compat`.
    pub warnings: Vec<String>,
    /// Глобальный (main/http) nginx-совместимый error_log. `None` — отдельного
    /// файла/ stderr-потока нет; tracing в stdout продолжает работать.
    pub error_log: Option<ErrorLog>,
}

impl Config {
    /// Сколько соединений процесс принимает сразу: `worker_processes * worker_connections`.
    pub fn connection_limit(&self) -> usize {
        (self.worker_processes.max(1) as usize).saturating_mul(self.max_connections as usize)
    }

    /// Сколько циклов accept поднимать при старте.
    pub fn accept_workers(&self) -> usize {
        self.worker_processes.max(1) as usize
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("не удалось прочитать {path}: {source}")]
    Read {
        path: String,
        source: std::io::Error,
    },
    #[error("конфиг не разобран: {0}")]
    Parse(String),
    #[error("{0}")]
    Invalid(String),
}

pub fn load(path: impl AsRef<Path>) -> Result<Config, ConfigError> {
    nginx_conf::load(path.as_ref())
}

/// Create a private, uniquely named directory under the system temp directory.
pub(crate) fn private_temp_dir(label: &str) -> std::path::PathBuf {
    use ring::rand::SecureRandom as _;
    let base = std::env::temp_dir();
    for _ in 0..16 {
        let mut raw = [0u8; 16];
        let suffix = if ring::rand::SystemRandom::new().fill(&mut raw).is_ok() {
            use std::fmt::Write as _;
            let mut text = String::with_capacity(raw.len() * 2);
            for byte in raw {
                let _ = write!(&mut text, "{byte:02x}");
            }
            text
        } else {
            use std::sync::atomic::{AtomicU64, Ordering};
            static FALLBACK: AtomicU64 = AtomicU64::new(0);
            format!(
                "{}-{}",
                std::process::id(),
                FALLBACK.fetch_add(1, Ordering::Relaxed)
            )
        };
        let path = base.join(format!("nginr-{label}-temp-{suffix}"));
        // mode() есть только на Unix, на Windows builder не изменяется.
        #[allow(unused_mut)]
        let mut builder = std::fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt as _;
            builder.mode(0o700);
        }
        match builder.create(&path) {
            Ok(()) => {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt as _;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
                }
                return path;
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(_) => return path,
        }
    }
    let path = base.join(format!(
        "nginr-{label}-temp-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|duration| duration.as_nanos())
            .unwrap_or(0)
    ));
    // mode() есть только на Unix, на Windows builder не изменяется.
    #[allow(unused_mut)]
    let mut builder = std::fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        builder.mode(0o700);
    }
    let _ = builder.create(&path);
    path
}
