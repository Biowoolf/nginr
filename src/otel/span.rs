//! Построение owned snapshot одного server-span'а в лог-фазе.
//!
//! Сеть здесь не выполняется: результат — [`SpanRecord`], который worker
//! сериализует и отправит асинхронно.

use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::vars::Req;

use super::config::{
    valid_attr_name, OtelGlobal, MAX_ATTR_VALUE, MAX_SPAN_ATTRS_BYTES, MAX_SPAN_NAME,
};
use super::context::RequestState;

pub static DROPPED_SPANS: AtomicU64 = AtomicU64::new(0);
pub static DROPPED_ATTRIBUTES: AtomicU64 = AtomicU64::new(0);

/// Значение OTLP AnyValue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OtelValue {
    Str(String),
    Int(i64),
    Bool(bool),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OtelAttribute {
    pub key: String,
    pub value: OtelValue,
}

/// Owned снимок спана, готовый для protobuf-кодирования.
#[derive(Clone, Debug)]
pub struct SpanRecord {
    pub trace_id: [u8; 16],
    pub span_id: [u8; 8],
    pub parent_span_id: Option<[u8; 8]>,
    pub trace_state: Option<String>,
    pub name: String,
    pub kind: u8,
    pub start_unix_nanos: u64,
    pub end_unix_nanos: u64,
    pub attributes: Vec<OtelAttribute>,
    /// OTLP Status.code: 0 UNSET, 2 ERROR.
    pub status_code: u8,
    pub flags: u32,
}

impl SpanRecord {
    pub fn set_int(&mut self, key: &str, value: i64) {
        if let Some(attribute) = self.attributes.iter_mut().find(|item| item.key == key) {
            attribute.value = OtelValue::Int(value);
        } else {
            self.attributes.push(OtelAttribute {
                key: key.to_string(),
                value: OtelValue::Int(value),
            });
        }
    }
}

/// Метаданные, известные по заголовкам/итоговому location.
pub struct SpanMeta<'a> {
    pub location_name: &'a str,
    pub method: &'a str,
    pub target_path: &'a str,
    pub scheme: &'a str,
    pub flavor: &'a str,
    pub user_agent: Option<&'a str>,
    pub request_content_length: u64,
    pub status: u16,
    pub host_name: &'a str,
    pub host_port: u16,
    pub peer_addr: &'a str,
    pub peer_port: u16,
    pub start_unix_nanos: u64,
    pub end_unix_nanos: u64,
}

pub fn now_unix_nanos() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| u64::try_from(duration.as_nanos()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

fn contains_credential_marker(value: &str) -> bool {
    const MARKERS: &[&str] = &[
        "authorization:",
        "proxy-authorization:",
        "cookie:",
        "set-cookie:",
        "bearer ",
        "basic ",
        "digest ",
        "token ",
        "password ",
        "secret ",
        "x-api-key:",
        "api_key=",
        "api-key=",
        "apikey=",
        "access_token=",
        "refresh_token=",
        "password=",
        "passwd=",
        "pwd=",
        "secret=",
        "token=",
        "client_secret=",
        "-----begin ",
    ];
    let lower = value.to_ascii_lowercase();
    MARKERS.iter().any(|marker| lower.contains(marker))
}

fn contains_url_userinfo(value: &str) -> bool {
    let mut rest = value;
    while let Some(index) = rest.find("://") {
        let after_scheme = &rest[index + 3..];
        let end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        if after_scheme[..end].contains('@') {
            return true;
        }
        rest = &after_scheme[end..];
    }
    false
}

/// Проверка пользовательского/стандартного значения: управляющие символы,
/// credential-маркеры и URL userinfo запрещены; значение не усекается.
pub fn valid_value(value: &str, max: usize) -> bool {
    value.len() <= max
        && !value
            .chars()
            .any(|ch| ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}'))
        && !contains_credential_marker(value)
        && !contains_url_userinfo(value)
}

fn target_path_only(value: &str) -> &str {
    match value.find(['?', '#']) {
        Some(index) => &value[..index],
        None => value,
    }
}

fn push_string(attributes: &mut Vec<OtelAttribute>, key: &str, value: &str) {
    if valid_value(value, MAX_ATTR_VALUE) {
        attributes.push(OtelAttribute {
            key: key.to_string(),
            value: OtelValue::Str(value.to_string()),
        });
    } else {
        DROPPED_ATTRIBUTES.fetch_add(1, Ordering::Relaxed);
    }
}

fn push_int(attributes: &mut Vec<OtelAttribute>, key: &str, value: i64) {
    attributes.push(OtelAttribute {
        key: key.to_string(),
        value: OtelValue::Int(value),
    });
}

/// Собрать спан. `None` — sampling=false или невалидное итоговое имя span;
/// в последнем случае span опускается, запрос не меняется.
pub fn build(
    _global: &OtelGlobal,
    state: &RequestState,
    req: &mut Req<'_>,
    meta: &SpanMeta<'_>,
) -> Option<SpanRecord> {
    if !state.sampled() {
        return None;
    }
    let context = state.context()?.clone();
    let level = state.level();
    let name = match &level.span_name {
        Some(template) => match req.expand(template) {
            Ok(value) => value,
            Err(()) => {
                DROPPED_SPANS.fetch_add(1, Ordering::Relaxed);
                return None;
            }
        },
        None => meta.location_name.to_string(),
    };
    if name.is_empty() || name.len() > MAX_SPAN_NAME || !valid_value(&name, MAX_SPAN_NAME) {
        DROPPED_SPANS.fetch_add(1, Ordering::Relaxed);
        return None;
    }

    let mut attributes = Vec::with_capacity(24);
    push_string(&mut attributes, "http.method", meta.method);
    push_string(
        &mut attributes,
        "http.target",
        target_path_only(meta.target_path),
    );
    if !meta.location_name.is_empty() {
        push_string(&mut attributes, "http.route", meta.location_name);
    }
    push_string(&mut attributes, "http.scheme", meta.scheme);
    push_string(&mut attributes, "http.flavor", meta.flavor);
    if let Some(user_agent) = meta.user_agent {
        // Для User-Agent контракт задаёт только длину и отсутствие control.
        if user_agent.len() <= MAX_ATTR_VALUE && !user_agent.chars().any(|ch| ch.is_control()) {
            attributes.push(OtelAttribute {
                key: "http.user_agent".to_string(),
                value: OtelValue::Str(user_agent.to_string()),
            });
        }
    }
    push_int(
        &mut attributes,
        "http.request_content_length",
        i64::try_from(meta.request_content_length).unwrap_or(i64::MAX),
    );
    push_int(&mut attributes, "http.response_content_length", 0);
    push_int(&mut attributes, "http.status_code", i64::from(meta.status));
    if !meta.host_name.is_empty() {
        push_string(&mut attributes, "net.host.name", meta.host_name);
    }
    let default_port = (meta.scheme == "http" && meta.host_port == 80)
        || (meta.scheme == "https" && meta.host_port == 443);
    if !default_port {
        push_int(&mut attributes, "net.host.port", i64::from(meta.host_port));
    }
    push_string(&mut attributes, "net.sock.peer.addr", meta.peer_addr);
    push_int(
        &mut attributes,
        "net.sock.peer.port",
        i64::from(meta.peer_port),
    );

    let mut custom_bytes = 0usize;
    for attribute in &level.span_attrs {
        let value = match req.expand(&attribute.value) {
            Ok(value) => value,
            Err(()) => {
                DROPPED_ATTRIBUTES.fetch_add(1, Ordering::Relaxed);
                continue;
            }
        };
        if !valid_attr_name(&attribute.name)
            || !valid_value(&value, MAX_ATTR_VALUE)
            || custom_bytes.saturating_add(value.len()) > MAX_SPAN_ATTRS_BYTES
        {
            DROPPED_ATTRIBUTES.fetch_add(1, Ordering::Relaxed);
            continue;
        }
        custom_bytes += value.len();
        attributes.push(OtelAttribute {
            key: attribute.name.clone(),
            value: OtelValue::Str(value),
        });
    }

    Some(SpanRecord {
        trace_id: context.trace_id,
        span_id: context.span_id,
        parent_span_id: context.parent_id,
        trace_state: context.tracestate.clone(),
        name,
        kind: 2,
        start_unix_nanos: meta.start_unix_nanos,
        end_unix_nanos: meta.end_unix_nanos,
        attributes,
        status_code: if meta.status >= 500 { 2 } else { 0 },
        flags: u32::from(state.sampled()),
    })
}

/// Завершение snapshot'а: сериализация/сеть выполняются только worker'ом.
pub fn finish(record: SpanRecord) {
    super::export::enqueue(record);
}
