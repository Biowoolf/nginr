//! Конфигурация трассировки из окружения, её пределы и типы режимов.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;

use super::propagation::validate_tracestate_vendor;

const DEFAULT_SLOW_MS: u64 = 1_000;
const DEFAULT_MAX_SPANS_PER_TRACE: usize = 64;
const DEFAULT_QUEUE_CAPACITY: usize = 1024;
pub(super) const DEFAULT_BATCH_SPANS: usize = 64;
pub(super) const DEFAULT_BATCH_INTERVAL_MS: u64 = 100;
const DEFAULT_TIMEOUT_MS: u64 = 2_000;
const DEFAULT_SERVICE_NAME: &str = "nginr";
const MIN_QUEUE_CAPACITY: usize = 16;
const MAX_QUEUE_CAPACITY: usize = 65_536;
const MIN_BATCH_SPANS: usize = 1;
const MAX_BATCH_SPANS: usize = 256;
const MIN_BATCH_INTERVAL_MS: u64 = 10;
const MAX_BATCH_INTERVAL_MS: u64 = 60_000;
const MIN_SPANS_PER_TRACE: usize = 2;
const MAX_SPANS_PER_TRACE: usize = 4_096;
const MAX_TIMEOUT_MS: u64 = 600_000;
/// Число повторных попыток экспорта по умолчанию: поведение без ретраев.
const DEFAULT_EXPORT_RETRIES: u64 = 0;
pub(super) const MAX_EXPORT_RETRIES: u32 = 10;
/// Базовая задержка перед первой повторной попыткой, мс.
const DEFAULT_EXPORT_BACKOFF_MS: u64 = 100;
const MIN_EXPORT_BACKOFF_MS: u64 = 1;
pub(super) const MAX_EXPORT_BACKOFF_MS: u64 = 60_000;
/// Предел размера PEM-файла корней (как у TLS/gRPC).
const MAX_CA_BYTES: u64 = 1024 * 1024;

/// Провалидированные корневые сертификаты `NGINR_TRACE_CA_CERTIFICATE`.
///
/// Хранятся отдельно от `TraceConfig`: так конфигурация остаётся `Clone +
/// Debug`, а транспорт получает уже разобранный и проверенный набор корней.
#[derive(Clone)]
pub(crate) struct TraceCa {
    roots: Arc<RootCertStore>,
}

impl TraceCa {
    pub(crate) fn roots(&self) -> &RootCertStore {
        &self.roots
    }

    pub(crate) fn from_roots(roots: RootCertStore) -> Self {
        Self {
            roots: Arc::new(roots),
        }
    }
}

impl std::fmt::Debug for TraceCa {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TraceCa")
            .field("roots", &self.roots.roots.len())
            .finish()
    }
}

/// Разобранный адрес OTLP/HTTP-коллектора.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TraceEndpoint {
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// Путь с query (начинается с `/`); по умолчанию `/v1/traces`.
    pub path: String,
}

impl TraceEndpoint {
    /// Разобрать `http(s)://host[:port][/path][?query]`. Учётные данные
    /// (`user:pass@`), фрагменты, пробелы и не-ASCII символы отклоняются.
    pub fn parse(raw: &str) -> Result<Self, String> {
        let text = raw.trim();
        let (https, rest) = if text
            .get(..7)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("http://"))
        {
            (false, &text[7..])
        } else if text
            .get(..8)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case("https://"))
        {
            (true, &text[8..])
        } else {
            return Err("NGINR_TRACE_ENDPOINT: ожидается http:// или https://".to_string());
        };
        let split = rest.find(['/', '?', '#']);
        let authority = split.map_or(rest, |index| &rest[..index]);
        let raw_path = split.map_or("", |index| &rest[index..]);
        if raw_path.contains('#') {
            return Err("NGINR_TRACE_ENDPOINT: фрагмент недопустим".to_string());
        }
        if authority.is_empty() {
            return Err("NGINR_TRACE_ENDPOINT: пустой хост".to_string());
        }
        if authority.contains('@') {
            return Err("NGINR_TRACE_ENDPOINT: учётные данные в URL недопустимы".to_string());
        }
        let (host, port_text) = if let Some(stripped) = authority.strip_prefix('[') {
            let Some(end) = stripped.find(']') else {
                return Err("NGINR_TRACE_ENDPOINT: незакрытая скобка IPv6".to_string());
            };
            let after = &stripped[end + 1..];
            let port = if after.is_empty() {
                None
            } else if let Some(port) = after.strip_prefix(':') {
                Some(port)
            } else {
                return Err("NGINR_TRACE_ENDPOINT: некорректный IPv6-хост".to_string());
            };
            (&stripped[..end], port)
        } else {
            match authority.matches(':').count() {
                0 => (authority, None),
                1 => {
                    let (host, port) = authority.split_once(':').unwrap_or((authority, ""));
                    (host, Some(port))
                }
                _ => {
                    return Err("NGINR_TRACE_ENDPOINT: IPv6-хост заключите в [скобки]".to_string());
                }
            }
        };
        if host.is_empty()
            || host.bytes().any(|byte| {
                !(0x21..=0x7e).contains(&byte)
                    || matches!(byte, b'/' | b'?' | b'#' | b'@' | b'[' | b']')
            })
        {
            return Err("NGINR_TRACE_ENDPOINT: некорректный хост".to_string());
        }
        let port = match port_text {
            None => {
                if https {
                    443
                } else {
                    80
                }
            }
            Some("") => return Err("NGINR_TRACE_ENDPOINT: пустой порт".to_string()),
            Some(text) => text
                .parse::<u16>()
                .ok()
                .filter(|&port| port != 0)
                .ok_or_else(|| "NGINR_TRACE_ENDPOINT: некорректный порт".to_string())?,
        };
        let path = if raw_path.is_empty() {
            "/v1/traces".to_string()
        } else if raw_path.starts_with('?') {
            format!("/{raw_path}")
        } else {
            raw_path.to_string()
        };
        if path.len() > 4096 || path.bytes().any(|byte| !(0x21..=0x7e).contains(&byte)) {
            return Err("NGINR_TRACE_ENDPOINT: некорректный путь".to_string());
        }
        Ok(TraceEndpoint {
            https,
            host: host.to_string(),
            port,
            path,
        })
    }

    pub(super) fn host_header(&self) -> String {
        let default_port = if self.https { 443 } else { 80 };
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        if self.port == default_port {
            host
        } else {
            format!("{host}:{}", self.port)
        }
    }
}

/// Режим tail-сэмплирования (`NGINR_TRACE_TAIL`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TraceTail {
    /// Сохранять не-head-sampled трейсы при ошибке/обрыве/медленности/5xx
    /// (поведение по умолчанию).
    #[default]
    Errors,
    /// Head-only: не выбранные head-сэмплированием root-спаны не получают
    /// Recorder, их дочерние спаны — no-op; ID трейса/спана при этом остаются
    /// валидными в контексте root-спана.
    Off,
}

impl TraceTail {
    /// Строгое значение переменной окружения: `errors` или `off` (нижний регистр).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "errors" => Some(TraceTail::Errors),
            "off" => Some(TraceTail::Off),
            _ => None,
        }
    }

    /// Каноническое имя для логов и документации.
    pub fn as_str(self) -> &'static str {
        match self {
            TraceTail::Errors => "errors",
            TraceTail::Off => "off",
        }
    }
}

/// Формат тела OTLP/HTTP-запроса (`NGINR_TRACE_PROTOCOL`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TraceProtocol {
    /// OTLP/HTTP JSON (`application/json`) — формат по умолчанию.
    #[default]
    Json,
    /// Бинарный OTLP/HTTP protobuf (`application/x-protobuf`), ручной wire encoder.
    Protobuf,
    /// OTLP/gRPC поверх HTTP/2 (`application/grpc`), путь
    /// `/opentelemetry.proto.collector.trace.v1.TraceService/Export`.
    Grpc,
}

impl TraceProtocol {
    /// Строгое значение переменной окружения: `json`, `protobuf` или `grpc`
    /// (нижний регистр).
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim() {
            "json" => Some(TraceProtocol::Json),
            "protobuf" => Some(TraceProtocol::Protobuf),
            "grpc" => Some(TraceProtocol::Grpc),
            _ => None,
        }
    }

    /// Значение HTTP-заголовка `Content-Type` (`application/grpc` для gRPC).
    pub fn content_type(self) -> &'static str {
        match self {
            TraceProtocol::Json => "application/json",
            TraceProtocol::Protobuf => "application/x-protobuf",
            TraceProtocol::Grpc => "application/grpc",
        }
    }

    /// Каноническое имя для логов и документации.
    pub fn as_str(self) -> &'static str {
        match self {
            TraceProtocol::Json => "json",
            TraceProtocol::Protobuf => "protobuf",
            TraceProtocol::Grpc => "grpc",
        }
    }
}

/// Конфигурация трассировки (читается из окружения в [`init`]).
#[derive(Clone, Debug)]
pub struct TraceConfig {
    pub sample_percent: u8,
    pub slow_ms: u64,
    pub max_spans_per_trace: usize,
    pub queue_capacity: usize,
    /// Максимум спанов в одном POST/RPC (1..=256, по умолчанию 64).
    pub batch_spans: usize,
    /// Интервал принудительного сброса неполного батча (10..=60000 мс).
    pub batch_interval: Duration,
    pub timeout: Duration,
    pub endpoint: Option<TraceEndpoint>,
    pub service_name: String,
    pub protocol: TraceProtocol,
    pub tail: TraceTail,
    /// Число повторных попыток экспорта батча после первой неудачи, 0..=10.
    /// По умолчанию 0 — ровно одна попытка, как до TRACE-EXPORT-01.
    pub export_retries: u32,
    /// Базовая задержка перед первой повторной попыткой (1..=60000 мс).
    /// Последующие задержки удваиваются; каждая отдельная задержка не больше
    /// 60000 мс.
    pub export_backoff: Duration,
    /// Путь из `NGINR_TRACE_CA_CERTIFICATE` (PEM), если переменная задана.
    pub ca_certificate: Option<PathBuf>,
    /// Разобранные корни из `ca_certificate`; `None` — встроенные webpki-roots.
    pub(crate) custom_ca: Option<TraceCa>,
    /// Собственная vendor-запись `key=value` для исходящего `tracestate`
    /// (`NGINR_TRACE_TRACESTATE_VENDOR`). `None` — исходный tracestate
    /// передаётся без изменений. Значение не является секретом, но и не
    /// логируется.
    pub tracestate_vendor: Option<String>,
}

impl Default for TraceConfig {
    fn default() -> Self {
        Self {
            sample_percent: 0,
            slow_ms: DEFAULT_SLOW_MS,
            max_spans_per_trace: DEFAULT_MAX_SPANS_PER_TRACE,
            queue_capacity: DEFAULT_QUEUE_CAPACITY,
            batch_spans: DEFAULT_BATCH_SPANS,
            batch_interval: Duration::from_millis(DEFAULT_BATCH_INTERVAL_MS),
            timeout: Duration::from_millis(DEFAULT_TIMEOUT_MS),
            endpoint: None,
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            protocol: TraceProtocol::Json,
            tail: TraceTail::Errors,
            export_retries: 0,
            export_backoff: Duration::from_millis(DEFAULT_EXPORT_BACKOFF_MS),
            ca_certificate: None,
            custom_ca: None,
            tracestate_vendor: None,
        }
    }
}

impl TraceConfig {
    /// Собирается ли трассировка (`NGINR_TRACE_SAMPLE_PERCENT > 0`).
    pub fn enabled(&self) -> bool {
        self.sample_percent > 0
    }

    /// Прочитать конфигурацию из переменных окружения процесса.
    pub fn from_env() -> Result<Self, String> {
        Self::parse(env_value)
    }

    pub(crate) fn parse<F>(get: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Result<Option<String>, String>,
    {
        let percent = number_env(&get, "NGINR_TRACE_SAMPLE_PERCENT", 0)?;
        if percent > 100 {
            return Err(format!(
                "NGINR_TRACE_SAMPLE_PERCENT={percent}: допустимо 0..=100"
            ));
        }
        let slow_ms = number_env(&get, "NGINR_TRACE_SLOW_MS", DEFAULT_SLOW_MS)?;
        let max_spans = number_env(
            &get,
            "NGINR_TRACE_MAX_SPANS_PER_TRACE",
            DEFAULT_MAX_SPANS_PER_TRACE as u64,
        )?;
        let max_spans_per_trace = usize::try_from(max_spans)
            .unwrap_or(usize::MAX)
            .clamp(MIN_SPANS_PER_TRACE, MAX_SPANS_PER_TRACE);
        let queue_capacity = number_env(
            &get,
            "NGINR_TRACE_QUEUE_CAPACITY",
            DEFAULT_QUEUE_CAPACITY as u64,
        )?;
        let queue_capacity = usize::try_from(queue_capacity)
            .unwrap_or(usize::MAX)
            .clamp(MIN_QUEUE_CAPACITY, MAX_QUEUE_CAPACITY);
        let batch_spans = number_env(&get, "NGINR_TRACE_BATCH_SPANS", DEFAULT_BATCH_SPANS as u64)?;
        let batch_spans = usize::try_from(batch_spans)
            .unwrap_or(usize::MAX)
            .clamp(MIN_BATCH_SPANS, MAX_BATCH_SPANS);
        let batch_interval_ms = number_env(
            &get,
            "NGINR_TRACE_BATCH_INTERVAL_MS",
            DEFAULT_BATCH_INTERVAL_MS,
        )?;
        let batch_interval = Duration::from_millis(
            batch_interval_ms.clamp(MIN_BATCH_INTERVAL_MS, MAX_BATCH_INTERVAL_MS),
        );
        let timeout_ms = number_env(&get, "NGINR_TRACE_TIMEOUT_MS", DEFAULT_TIMEOUT_MS)?;
        let timeout = Duration::from_millis(timeout_ms.clamp(1, MAX_TIMEOUT_MS));
        let export_retries =
            number_env(&get, "NGINR_TRACE_EXPORT_RETRIES", DEFAULT_EXPORT_RETRIES)?;
        let export_retries = u32::try_from(export_retries)
            .unwrap_or(u32::MAX)
            .min(MAX_EXPORT_RETRIES);
        let backoff_ms = number_env(
            &get,
            "NGINR_TRACE_EXPORT_BACKOFF_MS",
            DEFAULT_EXPORT_BACKOFF_MS,
        )?;
        let export_backoff =
            Duration::from_millis(backoff_ms.clamp(MIN_EXPORT_BACKOFF_MS, MAX_EXPORT_BACKOFF_MS));
        let (ca_certificate, custom_ca) = match get("NGINR_TRACE_CA_CERTIFICATE")? {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("NGINR_TRACE_CA_CERTIFICATE: пустое значение".to_string());
                }
                let path = PathBuf::from(trimmed);
                let roots = load_ca_roots(&path)?;
                (
                    Some(path),
                    Some(TraceCa {
                        roots: Arc::new(roots),
                    }),
                )
            }
            None => (None, None),
        };
        let protocol = match get("NGINR_TRACE_PROTOCOL")? {
            Some(raw) => TraceProtocol::parse(&raw).ok_or_else(|| {
                format!(
                    "NGINR_TRACE_PROTOCOL={:?}: допустимо json, protobuf или grpc",
                    raw.trim()
                )
            })?,
            None => TraceProtocol::Json,
        };
        let tail = match get("NGINR_TRACE_TAIL")? {
            Some(raw) => TraceTail::parse(&raw).ok_or_else(|| {
                format!(
                    "NGINR_TRACE_TAIL={:?}: допустимо errors или off",
                    raw.trim()
                )
            })?,
            None => TraceTail::Errors,
        };
        let endpoint = match get("NGINR_TRACE_ENDPOINT")? {
            Some(raw) if !raw.trim().is_empty() => Some(TraceEndpoint::parse(&raw)?),
            _ => None,
        };
        let tracestate_vendor = match get("NGINR_TRACE_TRACESTATE_VENDOR")? {
            Some(raw) if !raw.trim().is_empty() => {
                Some(validate_tracestate_vendor(&raw).ok_or_else(|| {
                    "NGINR_TRACE_TRACESTATE_VENDOR: ожидается один валидный key=value".to_string()
                })?)
            }
            _ => None,
        };
        let service_name = match get("NGINR_TRACE_SERVICE_NAME")? {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    return Err("NGINR_TRACE_SERVICE_NAME: пустое значение".to_string());
                }
                if trimmed.chars().any(char::is_control) {
                    return Err(
                        "NGINR_TRACE_SERVICE_NAME: управляющие символы недопустимы".to_string()
                    );
                }
                trimmed.to_string()
            }
            None => DEFAULT_SERVICE_NAME.to_string(),
        };
        Ok(TraceConfig {
            sample_percent: u8::try_from(percent).unwrap_or(100),
            slow_ms,
            max_spans_per_trace,
            queue_capacity,
            batch_spans,
            batch_interval,
            timeout,
            endpoint,
            service_name,
            protocol,
            tail,
            export_retries,
            export_backoff,
            ca_certificate,
            custom_ca,
            tracestate_vendor,
        })
    }
}

/// Прочитать PEM-корни из файла. Ошибка означает некорректную конфигурацию:
/// `init()` в этом случае оставляет трассировку выключенной. Поддерживаются
/// только PEM-сертификаты; файл больше 1 МиБ отклоняется.
fn load_ca_roots(path: &Path) -> Result<RootCertStore, String> {
    let metadata = std::fs::metadata(path)
        .map_err(|_| format!("NGINR_TRACE_CA_CERTIFICATE: нет файла {}", path.display()))?;
    if !metadata.is_file() {
        return Err(format!(
            "NGINR_TRACE_CA_CERTIFICATE: не обычный файл: {}",
            path.display()
        ));
    }
    if metadata.len() > MAX_CA_BYTES {
        return Err(format!(
            "NGINR_TRACE_CA_CERTIFICATE: файл больше 1 МиБ: {}",
            path.display()
        ));
    }
    let bytes = std::fs::read(path).map_err(|_| {
        format!(
            "NGINR_TRACE_CA_CERTIFICATE: не удалось прочитать {}",
            path.display()
        )
    })?;
    let certs = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| {
            format!(
                "NGINR_TRACE_CA_CERTIFICATE: PEM не разобран: {}",
                path.display()
            )
        })?;
    if certs.is_empty() {
        return Err(format!(
            "NGINR_TRACE_CA_CERTIFICATE: нет PEM-сертификатов: {}",
            path.display()
        ));
    }
    let mut roots = RootCertStore::empty();
    for cert in certs {
        roots.add(cert).map_err(|_| {
            format!(
                "NGINR_TRACE_CA_CERTIFICATE: сертификат не принят: {}",
                path.display()
            )
        })?;
    }
    if roots.is_empty() {
        return Err(format!(
            "NGINR_TRACE_CA_CERTIFICATE: нет корневых сертификатов: {}",
            path.display()
        ));
    }
    Ok(roots)
}

fn env_value(name: &str) -> Result<Option<String>, String> {
    match std::env::var(name) {
        Ok(value) => Ok(Some(value)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(format!("{name}: значение не в UTF-8")),
    }
}

fn number_env<F>(get: &F, name: &str, default: u64) -> Result<u64, String>
where
    F: Fn(&str) -> Result<Option<String>, String>,
{
    match get(name)? {
        None => Ok(default),
        Some(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return Err(format!("{name}: пустое значение"));
            }
            trimmed
                .parse::<u64>()
                .map_err(|_| format!("{name}: ожидается целое 0..={}", u64::MAX))
        }
    }
}
