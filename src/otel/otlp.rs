//! Динамический OTLP protobuf-кодировщик nginx-профиля.
//!
//! В отличие от TRACE-001 здесь имена/значения атрибутов и resource задаются
//! конфигурацией. Allowlist TRACE-001 не ослабляется: этот кодировщик
//! используется только OTel-профилем.

use super::config::OtelGlobal;
use super::span::{OtelValue, SpanRecord};

const WIRE_VARINT: u32 = 0;
const WIRE_FIXED64: u32 = 1;
const WIRE_LEN: u32 = 2;
const WIRE_FIXED32: u32 = 5;

fn varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    varint(out, u64::from((field << 3) | wire));
}

fn varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    tag(out, field, WIRE_VARINT);
    varint(out, value);
}

fn bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    tag(out, field, WIRE_LEN);
    varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn string_field(out: &mut Vec<u8>, field: u32, value: &str) {
    bytes_field(out, field, value.as_bytes());
}

fn fixed64_field(out: &mut Vec<u8>, field: u32, value: u64) {
    tag(out, field, WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn fixed32_field(out: &mut Vec<u8>, field: u32, value: u32) {
    tag(out, field, WIRE_FIXED32);
    out.extend_from_slice(&value.to_le_bytes());
}

fn any_value(value: &OtelValue) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        OtelValue::Str(text) => string_field(&mut out, 1, text),
        OtelValue::Bool(flag) => varint_field(&mut out, 2, u64::from(*flag)),
        OtelValue::Int(number) => varint_field(&mut out, 3, *number as u64),
    }
    out
}

fn key_value(key: &str, value: &OtelValue) -> Vec<u8> {
    let mut out = Vec::new();
    string_field(&mut out, 1, key);
    bytes_field(&mut out, 2, &any_value(value));
    out
}

fn encode_span(span: &SpanRecord) -> Vec<u8> {
    let mut out = Vec::new();
    bytes_field(&mut out, 1, &span.trace_id);
    bytes_field(&mut out, 2, &span.span_id);
    if let Some(trace_state) = span.trace_state.as_deref() {
        if !trace_state.is_empty() {
            string_field(&mut out, 3, trace_state);
        }
    }
    if let Some(parent) = span.parent_span_id {
        bytes_field(&mut out, 4, &parent);
    }
    string_field(&mut out, 5, &span.name);
    varint_field(&mut out, 6, u64::from(span.kind));
    fixed64_field(&mut out, 7, span.start_unix_nanos);
    fixed64_field(&mut out, 8, span.end_unix_nanos);
    for attribute in &span.attributes {
        bytes_field(&mut out, 9, &key_value(&attribute.key, &attribute.value));
    }
    let mut status = Vec::new();
    varint_field(&mut status, 3, u64::from(span.status_code));
    bytes_field(&mut out, 15, &status);
    fixed32_field(&mut out, 16, span.flags);
    out
}

fn resource_message(global: &OtelGlobal) -> Vec<u8> {
    let mut out = Vec::new();
    for (key, value) in &global.resource_attrs {
        if key == "service.name" {
            continue;
        }
        let value = OtelValue::Str(value.clone());
        bytes_field(&mut out, 1, &key_value(key, &value));
    }
    let value = OtelValue::Str(global.service_name.clone());
    bytes_field(&mut out, 1, &key_value("service.name", &value));
    out
}

fn scope_message() -> Vec<u8> {
    let mut out = Vec::new();
    string_field(&mut out, 1, "nginr");
    string_field(&mut out, 2, env!("CARGO_PKG_VERSION"));
    out
}

/// `ExportTraceServiceRequest` для одной пачки спанов.
pub fn encode_request(global: &OtelGlobal, spans: &[SpanRecord]) -> Vec<u8> {
    if spans.is_empty() {
        return Vec::new();
    }
    let mut scope_spans = Vec::new();
    bytes_field(&mut scope_spans, 1, &scope_message());
    for span in spans {
        bytes_field(&mut scope_spans, 2, &encode_span(span));
    }
    let mut resource_spans = Vec::new();
    bytes_field(&mut resource_spans, 1, &resource_message(global));
    bytes_field(&mut resource_spans, 2, &scope_spans);
    let mut request = Vec::new();
    bytes_field(&mut request, 1, &resource_spans);
    request
}
