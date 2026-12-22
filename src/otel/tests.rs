use hyper::HeaderMap;

use super::config::{valid_attr_name, OtelGlobal, OtelLevel, TraceContextMode};
use super::context::{create_context, RequestState};
use super::sampling::sampled;
use super::span::{OtelAttribute, OtelValue, SpanMeta, SpanRecord};
use crate::trace::parse_traceparent;
use crate::vars::{HttpVars, Parts, Req};

fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in pairs {
        out.append(
            hyper::header::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            hyper::header::HeaderValue::from_str(value).unwrap(),
        );
    }
    out
}

#[test]
fn sampling_truth_is_only_on_or_one() {
    assert!(sampled(Ok("on")));
    assert!(sampled(Ok("1")));
    for value in ["off", "0", "ON", "true", "", " 1"] {
        assert!(!sampled(Ok(value)), "{value:?}");
    }
    assert!(!sampled(Err(())));
}

#[test]
fn attribute_name_limits() {
    for name in ["http.method", "net.sock.peer.addr", "_x", "a"] {
        assert!(valid_attr_name(name), "{name}");
    }
    let long = "a".repeat(65);
    for name in ["", "1x", "-x", "a b", "a/b", long.as_str()] {
        assert!(!valid_attr_name(name), "{name}");
    }
}

#[test]
fn ignore_and_inject_do_not_read_incoming_parent() {
    let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let map = headers(&[("traceparent", incoming), ("tracestate", "rojo=1")]);
    for mode in [TraceContextMode::Ignore, TraceContextMode::Inject] {
        let context = create_context(&map, mode);
        assert_ne!(context.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert!(context.parent_id.is_none());
        assert!(!context.parent_sampled);
        assert!(context.tracestate.is_none());
        assert_ne!(context.span_id, context.parent_id.unwrap_or([0; 8]));
    }
}

#[test]
fn extract_and_propagate_inherit_ids_and_tracestate() {
    let incoming = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    let map = headers(&[("traceparent", incoming), ("tracestate", "rojo=1,congo=2")]);
    for mode in [TraceContextMode::Extract, TraceContextMode::Propagate] {
        let context = create_context(&map, mode);
        assert_eq!(context.trace_id_hex(), "4bf92f3577b34da6a3ce929d0e0e4736");
        assert_eq!(context.parent_id_hex(), "00f067aa0ba902b7");
        assert_ne!(context.span_id_hex(), "00f067aa0ba902b7");
        assert!(context.parent_sampled);
        assert_eq!(context.tracestate.as_deref(), Some("rojo=1,congo=2"));
        let outgoing = context.traceparent(true);
        let (trace, span, flags) = parse_traceparent(&outgoing).unwrap();
        assert_eq!(trace, context.trace_id);
        assert_eq!(span, context.span_id);
        assert_eq!(flags, 1);
    }
}

#[test]
fn invalid_and_duplicate_traceparent_are_ignored() {
    let zero = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";
    let valid = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
    for map in [
        headers(&[("traceparent", zero)]),
        headers(&[("traceparent", "garbage")]),
        headers(&[("traceparent", valid), ("traceparent", valid)]),
    ] {
        let context = create_context(&map, TraceContextMode::Extract);
        assert!(context.parent_id.is_none());
        assert!(!context.parent_sampled);
    }
}

#[test]
fn invalid_tracestate_is_not_passed() {
    let map = headers(&[
        (
            "traceparent",
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00",
        ),
        ("tracestate", "bad state"),
    ]);
    let context = create_context(&map, TraceContextMode::Propagate);
    assert!(context.tracestate.is_none());
    assert!(!context.parent_sampled);
}

#[test]
fn sampling_decision_is_fixed_once() {
    let mut state = RequestState::default();
    assert!(!state.decided());
    state.decide(true);
    state.decide(false);
    assert!(state.decided());
    assert!(state.sampled());
    assert!(state.is_active());
    assert!(OtelLevel::default().is_default());
    assert_eq!(OtelGlobal::default().service_name, "unknown_service:nginx");
}

#[test]
fn dynamic_otlp_encodes_resource_service_and_span_state() {
    let global = OtelGlobal {
        service_name: "svc".to_string(),
        resource_attrs: vec![
            ("env".to_string(), "test".to_string()),
            ("service.name".to_string(), "must-be-overridden".to_string()),
        ],
        exporter: None,
        present: true,
    };
    let span = SpanRecord {
        trace_id: [1; 16],
        span_id: [2; 8],
        parent_span_id: Some([3; 8]),
        trace_state: Some("rojo=1".to_string()),
        name: "GET /".to_string(),
        kind: 2,
        start_unix_nanos: 10,
        end_unix_nanos: 20,
        attributes: vec![
            OtelAttribute {
                key: "http.method".to_string(),
                value: OtelValue::Str("GET".to_string()),
            },
            OtelAttribute {
                key: "http.status_code".to_string(),
                value: OtelValue::Int(200),
            },
        ],
        status_code: 0,
        flags: 1,
    };
    let encoded = super::otlp::encode_request(&global, std::slice::from_ref(&span));
    assert!(!encoded.is_empty());
    let text = String::from_utf8_lossy(&encoded);
    assert!(text.contains("svc"));
    // Resource-атрибут service.name не должен попасть в OTLP: его всегда
    // перекрывает реальное имя сервиса из otel_service_name.
    assert!(!text.contains("must-be-overridden"));
    assert!(text.contains("rojo=1"));
    assert!(text.contains("GET /"));
    assert!(super::otlp::encode_request(&global, &[]).is_empty());
}

#[test]
fn http_target_exports_path_without_query_and_fragment() {
    let mut state = RequestState::default();
    state.decide(true);
    state.set_context(create_context(&HeaderMap::new(), TraceContextMode::Ignore));

    let http = HttpVars::default();
    let mut req = Req::from_parts(Parts::default(), HeaderMap::new(), &http);
    let meta = SpanMeta {
        location_name: "root",
        method: "GET",
        target_path: "/search?code=secret#frag",
        scheme: "https",
        flavor: "1.1",
        user_agent: None,
        request_content_length: 0,
        status: 200,
        host_name: "example.test",
        host_port: 443,
        peer_addr: "127.0.0.1",
        peer_port: 12345,
        start_unix_nanos: 1,
        end_unix_nanos: 2,
    };
    let span = super::span::build(&OtelGlobal::default(), &state, &mut req, &meta).unwrap();
    let target = span
        .attributes
        .iter()
        .find(|attribute| attribute.key == "http.target");
    assert_eq!(
        target.map(|attribute| &attribute.value),
        Some(&OtelValue::Str("/search".to_string()))
    );
    let encoded = super::otlp::encode_request(&OtelGlobal::default(), &[span]);
    let text = String::from_utf8_lossy(&encoded);
    assert!(!text.contains("code=secret"));
    assert!(!text.contains("#frag"));
}
