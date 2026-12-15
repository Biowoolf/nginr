//! Кодирование OTLP: JSON и ручной protobuf wire-encoder.

use super::attributes::is_exportable_attribute;
use super::model::{
    has_server_error_status, outcome_is_error, AttributeValue, SpanData, TraceBatch,
};
use super::util::hex;

/// Кодирование OTLP/HTTP JSON (`resourceSpans`). Каждая пачка — один
/// `resourceSpans` (один трейс, спаны сгруппированы по trace_id); resource
/// содержит `service.name`, scope — `nginr`. Для каждого спана добавляются
/// канонические атрибуты `outcome` и `duration_ms` (пользовательские с такими
/// ключами игнорируются), статус: `complete` => OK(1), остальное => Error(2).
pub fn otlp_json(batches: &[TraceBatch], service_name: &str) -> Vec<u8> {
    use serde_json::{json, Value};
    let resource = json!({
        "attributes": [
            { "key": "service.name", "value": { "stringValue": service_name } }
        ]
    });
    let mut resource_spans: Vec<Value> = Vec::with_capacity(batches.len());
    for batch in batches {
        if batch.spans.is_empty() {
            continue;
        }
        let spans: Vec<Value> = batch.spans.iter().map(otlp_span).collect();
        resource_spans.push(json!({
            "resource": resource.clone(),
            "scopeSpans": [{
                "scope": { "name": "nginr", "version": env!("CARGO_PKG_VERSION") },
                "spans": spans
            }]
        }));
    }
    let root = json!({ "resourceSpans": resource_spans });
    serde_json::to_vec(&root).unwrap_or_default()
}

fn otlp_span(span: &SpanData) -> serde_json::Value {
    use serde_json::{json, Map, Value};
    let mut attributes: Vec<Value> = Vec::with_capacity(span.attributes.len() + 2);
    for attribute in &span.attributes {
        // Defense-in-depth: даже прямое заполнение публичного SpanData не
        // протащит unknown/чувствительный ключ, небезопасное значение или
        // пользовательские подделки канонических outcome/duration_ms.
        if !is_exportable_attribute(attribute) {
            continue;
        }
        let value = match &attribute.value {
            AttributeValue::Str(text) => json!({ "stringValue": text }),
            AttributeValue::Int(number) => json!({ "intValue": number.to_string() }),
            AttributeValue::Bool(flag) => json!({ "boolValue": flag }),
        };
        attributes.push(json!({ "key": attribute.key, "value": value }));
    }
    attributes.push(json!({ "key": "outcome", "value": { "stringValue": span.outcome } }));
    attributes.push(json!({
        "key": "duration_ms",
        "value": { "intValue": span.duration_ms.to_string() }
    }));
    let mut object = Map::new();
    object.insert("traceId".into(), Value::String(hex(&span.trace_id)));
    object.insert("spanId".into(), Value::String(hex(&span.span_id)));
    if let Some(parent) = span.parent_span_id {
        object.insert("parentSpanId".into(), Value::String(hex(&parent)));
    }
    object.insert("flags".into(), json!(u32::from(span.trace_flags)));
    object.insert("name".into(), Value::String(span.name.to_string()));
    object.insert("kind".into(), json!(span.kind.otlp_code()));
    object.insert(
        "startTimeUnixNano".into(),
        Value::String(span.start_unix_nanos.to_string()),
    );
    object.insert(
        "endTimeUnixNano".into(),
        Value::String(span.end_unix_nanos.to_string()),
    );
    object.insert("attributes".into(), Value::Array(attributes));
    let status = if outcome_is_error(span.outcome) || has_server_error_status(&span.attributes) {
        json!({ "code": 2, "message": span.outcome })
    } else {
        json!({ "code": 1 })
    };
    object.insert("status".into(), status);
    Value::Object(object)
}

// Protobuf wire types: https://protobuf.dev/programming-guides/encoding/.
const PB_WIRE_VARINT: u32 = 0;
const PB_WIRE_FIXED64: u32 = 1;
const PB_WIRE_LEN: u32 = 2;
const PB_WIRE_FIXED32: u32 = 5;

/// Base-128 varint (для tag, length и varint-полей).
fn pb_varint(out: &mut Vec<u8>, mut value: u64) {
    while value >= 0x80 {
        out.push((value as u8 & 0x7f) | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn pb_tag(out: &mut Vec<u8>, field: u32, wire: u32) {
    pb_varint(out, u64::from((field << 3) | wire));
}

fn pb_varint_field(out: &mut Vec<u8>, field: u32, value: u64) {
    pb_tag(out, field, PB_WIRE_VARINT);
    pb_varint(out, value);
}

fn pb_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    pb_tag(out, field, PB_WIRE_LEN);
    pb_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn pb_string_field(out: &mut Vec<u8>, field: u32, value: &str) {
    pb_bytes_field(out, field, value.as_bytes());
}

fn pb_fixed64_field(out: &mut Vec<u8>, field: u32, value: u64) {
    pb_tag(out, field, PB_WIRE_FIXED64);
    out.extend_from_slice(&value.to_le_bytes());
}

fn pb_fixed32_field(out: &mut Vec<u8>, field: u32, value: u32) {
    pb_tag(out, field, PB_WIRE_FIXED32);
    out.extend_from_slice(&value.to_le_bytes());
}

/// `opentelemetry.proto.common.v1.AnyValue`: string_value=1, bool_value=2,
/// int_value=3. Для oneof скалярных полей нулевое значение (bool false,
/// int 0) всё равно сериализуется, чтобы значение было задано явно.
fn pb_any_value(value: &AttributeValue) -> Vec<u8> {
    let mut out = Vec::new();
    match value {
        AttributeValue::Str(text) => pb_string_field(&mut out, 1, text),
        AttributeValue::Bool(flag) => pb_varint_field(&mut out, 2, u64::from(*flag)),
        // int64 — varint с дополнением до 64 бит; отрицательные значения
        // кодируются как 10-байтовый two's complement.
        AttributeValue::Int(number) => pb_varint_field(&mut out, 3, *number as u64),
    }
    out
}

/// `KeyValue`: key=1, value=2 (AnyValue).
fn pb_key_value(key: &str, value: &AttributeValue) -> Vec<u8> {
    let mut out = Vec::new();
    pb_string_field(&mut out, 1, key);
    pb_bytes_field(&mut out, 2, &pb_any_value(value));
    out
}

/// `opentelemetry.proto.trace.v1.Span` (поля по актуальному opentelemetry-proto):
/// trace_id=1, span_id=2, trace_state=3 (пуст — опускаем), parent_span_id=4,
/// name=5, kind=6, start_time_unix_nano=7 (fixed64), end_time_unix_nano=8
/// (fixed64), attributes=9, status=15, flags=16 (fixed32).
fn pb_span(span: &SpanData) -> Vec<u8> {
    let mut out = Vec::new();
    pb_bytes_field(&mut out, 1, &span.trace_id);
    pb_bytes_field(&mut out, 2, &span.span_id);
    if let Some(parent) = span.parent_span_id {
        pb_bytes_field(&mut out, 4, &parent);
    }
    pb_string_field(&mut out, 5, span.name);
    pb_varint_field(&mut out, 6, u64::from(span.kind.otlp_code()));
    pb_fixed64_field(&mut out, 7, span.start_unix_nanos);
    pb_fixed64_field(&mut out, 8, span.end_unix_nanos);
    for attribute in &span.attributes {
        // Та же allowlist-политика, что и в JSON-кодировщике.
        if !is_exportable_attribute(attribute) {
            continue;
        }
        pb_bytes_field(&mut out, 9, &pb_key_value(attribute.key, &attribute.value));
    }
    let outcome = AttributeValue::Str(span.outcome.to_string());
    pb_bytes_field(&mut out, 9, &pb_key_value("outcome", &outcome));
    let duration = AttributeValue::Int(i64::try_from(span.duration_ms).unwrap_or(i64::MAX));
    pb_bytes_field(&mut out, 9, &pb_key_value("duration_ms", &duration));
    // Status: message=2, code=3 (поле 1 зарезервировано в opentelemetry-proto).
    let mut status = Vec::new();
    if outcome_is_error(span.outcome) || has_server_error_status(&span.attributes) {
        pb_string_field(&mut status, 2, span.outcome);
        pb_varint_field(&mut status, 3, 2);
    } else {
        pb_varint_field(&mut status, 3, 1);
    }
    pb_bytes_field(&mut out, 15, &status);
    pb_fixed32_field(&mut out, 16, u32::from(span.trace_flags));
    out
}

/// Кодирование OTLP/HTTP protobuf (`ExportTraceServiceRequest`) вручную, без
/// внешних зависимостей.
///
/// Структура: `ExportTraceServiceRequest.resource_spans=1` (повторяется для
/// каждой непустой пачки — как `resourceSpans` в JSON);
/// `ResourceSpans.resource=1/scope_spans=2`; `Resource.attributes=1`;
/// `ScopeSpans.scope=1/spans=2`; `InstrumentationScope.name=1/version=2`.
/// Resource содержит `service.name = service_name`, scope — `nginr` и версию
/// крейта. Для каждого спана, как и в [`otlp_json`], добавляются канонические
/// атрибуты `outcome` (string) и `duration_ms` (int), а пользовательские
/// атрибуты с этими ключами игнорируются; `complete` даёт Status.code=1,
/// остальные исходы или HTTP status >=500 — Status.code=2 с message=outcome.
/// `TraceBatch.dropped_spans` в провод не кодируется (это диагностический счётчик).
pub fn otlp_protobuf(batches: &[TraceBatch], service_name: &str) -> Vec<u8> {
    let mut request = Vec::new();
    let service = AttributeValue::Str(service_name.to_string());
    let mut resource = Vec::new();
    pb_bytes_field(&mut resource, 1, &pb_key_value("service.name", &service));
    let mut scope = Vec::new();
    pb_string_field(&mut scope, 1, "nginr");
    pb_string_field(&mut scope, 2, env!("CARGO_PKG_VERSION"));
    for batch in batches {
        if batch.spans.is_empty() {
            continue;
        }
        let mut scope_spans = Vec::new();
        pb_bytes_field(&mut scope_spans, 1, &scope);
        for span in &batch.spans {
            pb_bytes_field(&mut scope_spans, 2, &pb_span(span));
        }
        let mut resource_spans = Vec::new();
        pb_bytes_field(&mut resource_spans, 1, &resource);
        pb_bytes_field(&mut resource_spans, 2, &scope_spans);
        pb_bytes_field(&mut request, 1, &resource_spans);
    }
    request
}
