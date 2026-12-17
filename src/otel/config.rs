//! Модель nginx-профиля OTel: директивы, наследование и лимиты.
//!
//! Здесь нет разбора конфигурации (он живёт в `nginx_conf.rs`) и нет сети.
//! `OtelGlobal` — http-уровень (service/resource/exporter), `OtelLevel` —
//! эффективные значения http/server/location, которые наследуются как в nginx.

use std::path::Path;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;
use rustls::RootCertStore;

use crate::trace::{TraceCa, TraceEndpoint};
use crate::vars::Template;

pub const DEFAULT_SERVICE_NAME: &str = "unknown_service:nginx";
pub const MAX_SERVICE_NAME: usize = 128;
pub const MAX_RESOURCE_ATTRS: usize = 64;
pub const MAX_SPAN_ATTRS: usize = 64;
pub const MAX_ATTR_NAME: usize = 64;
pub const MAX_ATTR_VALUE: usize = 1024;
pub const MAX_SPAN_ATTRS_BYTES: usize = 8192;
pub const MAX_SPAN_NAME: usize = 256;
pub const MAX_CA_BYTES: u64 = 1024 * 1024;
pub const MAX_HEADERS: usize = 16;
pub const MAX_HEADER_VALUE: usize = 2048;
pub const MAX_HEADERS_BYTES: usize = 8192;
pub const MIN_INTERVAL: Duration = Duration::from_millis(10);
pub const MAX_INTERVAL: Duration = Duration::from_secs(3600);
pub const DEFAULT_INTERVAL: Duration = Duration::from_secs(5);
pub const DEFAULT_BATCH_SIZE: usize = 512;
pub const MAX_BATCH_SIZE: usize = 2048;
pub const DEFAULT_BATCH_COUNT: usize = 4;
pub const MAX_BATCH_COUNT: usize = 16;

/// `otel_trace_context`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TraceContextMode {
    #[default]
    Ignore,
    Extract,
    Inject,
    Propagate,
}

impl TraceContextMode {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "ignore" => Some(Self::Ignore),
            "extract" => Some(Self::Extract),
            "inject" => Some(Self::Inject),
            "propagate" => Some(Self::Propagate),
            _ => None,
        }
    }
}

/// `otel_span_attr name value`: имя-литерал и complex value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtelSpanAttr {
    pub name: String,
    pub value: Template,
}

/// Эффективные значения уровня http/server/location.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OtelLevel {
    /// `None` — директива на этом уровне/у предков не задана (off).
    pub trace: Option<Template>,
    pub context: TraceContextMode,
    pub span_name: Option<Template>,
    /// Локальный список целиком заменяет унаследованный.
    pub span_attrs: Vec<OtelSpanAttr>,
    /// Был ли на этом уровне (или у предка) хоть один `otel_*`.
    pub present: bool,
}

impl OtelLevel {
    pub fn is_default(&self) -> bool {
        !self.present
            && self.trace.is_none()
            && self.context == TraceContextMode::Ignore
            && self.span_name.is_none()
            && self.span_attrs.is_empty()
    }
}

/// Проверенное имя атрибута: `[A-Za-z_][A-Za-z0-9_.-]{0,63}`.
pub fn valid_attr_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_ATTR_NAME {
        return false;
    }
    let mut chars = name.chars();
    match chars.next() {
        Some(first) if first.is_ascii_alphabetic() || first == '_' => {
            chars.all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '-'))
        }
        _ => false,
    }
}

/// Проверенное имя gRPC metadata (после lower-case). Значение не логируется.
pub fn valid_grpc_header_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
        })
}

/// Проверенное значение gRPC metadata: без CR/LF/управляющих символов.
pub fn valid_grpc_header_value(value: &str) -> bool {
    value.len() <= MAX_HEADER_VALUE
        && !value
            .bytes()
            .any(|byte| byte < 0x20 || byte == 0x7f || byte == b'\r' || byte == b'\n')
}

/// Провалидированный HTTPS-конфиг OTLP/gRPC. `headers` — секрет: не попадает
/// в `Debug` и сообщения об ошибках.
#[derive(Clone)]
pub struct OtelExporter {
    pub(crate) endpoint: TraceEndpoint,
    pub(crate) ca: Option<TraceCa>,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) interval: Duration,
    pub(crate) batch_size: usize,
    pub(crate) batch_count: usize,
}

impl std::fmt::Debug for OtelExporter {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("OtelExporter")
            .field("endpoint", &self.endpoint)
            .field("ca", &self.ca)
            .field("headers", &self.headers.len())
            .field("interval", &self.interval)
            .field("batch_size", &self.batch_size)
            .field("batch_count", &self.batch_count)
            .finish()
    }
}

/// `OtelGlobal` — http-уровень конфигурации.
#[derive(Clone, Debug)]
pub struct OtelGlobal {
    pub service_name: String,
    pub resource_attrs: Vec<(String, String)>,
    pub exporter: Option<OtelExporter>,
    /// Хоть одна OTel-директива была разобрана (для mutual exclusion с TRACE-001).
    pub present: bool,
}

impl Default for OtelGlobal {
    fn default() -> Self {
        Self {
            service_name: DEFAULT_SERVICE_NAME.to_string(),
            resource_attrs: Vec::new(),
            exporter: None,
            present: false,
        }
    }
}

/// Прочитать PEM-файл доверенных CA. Файл проверяется при загрузке конфига:
/// обычный файл, непустой, ≤1 МиБ, только PEM-сертификаты.
pub(crate) fn load_trusted_certificate(path: &Path) -> Result<TraceCa, String> {
    let metadata =
        std::fs::metadata(path).map_err(|_| "trusted_certificate: файл не найден".to_string())?;
    if !metadata.is_file() {
        return Err("trusted_certificate: не обычный файл".to_string());
    }
    if metadata.len() > MAX_CA_BYTES {
        return Err("trusted_certificate: файл больше 1 МиБ".to_string());
    }
    let bytes =
        std::fs::read(path).map_err(|_| "trusted_certificate: файл не прочитан".to_string())?;
    let certificates = CertificateDer::pem_slice_iter(&bytes)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| "trusted_certificate: PEM не разобран".to_string())?;
    if certificates.is_empty() {
        return Err("trusted_certificate: нет PEM-сертификатов".to_string());
    }
    let mut roots = RootCertStore::empty();
    for certificate in certificates {
        roots
            .add(certificate)
            .map_err(|_| "trusted_certificate: сертификат не принят".to_string())?;
    }
    if roots.is_empty() {
        return Err("trusted_certificate: нет корневых сертификатов".to_string());
    }
    Ok(TraceCa::from_roots(roots))
}
