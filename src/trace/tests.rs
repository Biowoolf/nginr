//! Модульные тесты трассировки (перенесены из старого `trace.rs` без изменения логики).

use super::export::{offer, run_worker, Counters, WorkerConfig};
use super::model::remote_from_parent;
use super::util::{hex, lock};
use super::*;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
const TRACEPARENT: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
const ZERO_TRACE: &str = "00-00000000000000000000000000000000-00f067aa0ba902b7-01";
const ZERO_SPAN: &str = "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01";

fn attr<'a>(span: &'a SpanData, key: &str) -> Option<&'a AttributeValue> {
    span.attributes
        .iter()
        .find(|attribute| attribute.key == key)
        .map(|attribute| &attribute.value)
}

fn exported(capture: &Capture) -> Vec<TraceBatch> {
    lock(capture).clone()
}

#[test]
fn traceparent_parses_strictly() {
    let (trace, span, flags) = parse_traceparent(TRACEPARENT).unwrap();
    assert_eq!(hex(&trace), "4bf92f3577b34da6a3ce929d0e0e4736");
    assert_eq!(hex(&span), "00f067aa0ba902b7");
    assert_eq!(flags, 0x01);

    // Верхний регистр, другая версия, лишние символы/пробелы, неверная длина.
    assert!(parse_traceparent(&TRACEPARENT.to_uppercase()).is_none());
    assert!(parse_traceparent(&TRACEPARENT.replacen("00-", "01-", 1)).is_none());
    assert!(parse_traceparent(&TRACEPARENT.replacen("00-", "ff-", 1)).is_none());
    assert!(parse_traceparent(&format!("{TRACEPARENT}-extra")).is_none());
    assert!(parse_traceparent(&format!(" {TRACEPARENT}")).is_none());
    assert!(parse_traceparent(&TRACEPARENT.replace('-', "")).is_none());
    assert!(parse_traceparent("").is_none());
    // Нулевые trace_id/span_id запрещены.
    assert!(parse_traceparent(ZERO_TRACE).is_none());
    assert!(parse_traceparent(ZERO_SPAN).is_none());
    // Не hex-символы.
    assert!(parse_traceparent(&TRACEPARENT.replacen("4bf9", "4bfg", 1)).is_none());
    // sampled=0 допустим, неизвестные биты flags сохраняются.
    let (_, _, flags) = parse_traceparent(&TRACEPARENT.replacen("-01", "-00", 1)).unwrap();
    assert_eq!(flags, 0);
    let (_, _, flags) = parse_traceparent(&TRACEPARENT.replacen("-01", "-09", 1)).unwrap();
    assert_eq!(flags, 0x09);
    // from_remote отклоняет нули и хранит span_id удалённого родителя.
    assert!(TraceContext::from_remote([0; 16], span, 1).is_none());
    assert!(TraceContext::from_remote(trace, [0; 8], 1).is_none());
    let remote = TraceContext::from_remote(trace, span, 1).unwrap();
    assert_eq!(remote.span_id, span);
    assert_eq!(remote.traceparent(), TRACEPARENT);
}

#[test]
fn tracestate_validates_normalizes_and_bounds() {
    assert_eq!(
        validate_tracestate("rojo=1, congo=t61rcWkgMzE").as_deref(),
        Some("rojo=1,congo=t61rcWkgMzE")
    );
    assert_eq!(
        validate_tracestate("  a=1\t,\tb=2  ").as_deref(),
        Some("a=1,b=2")
    );
    assert_eq!(
        validate_tracestate("tenant@system=v_1-2/3").as_deref(),
        Some("tenant@system=v_1-2/3")
    );
    assert_eq!(
        validate_tracestate("rojo=hello world").as_deref(),
        Some("rojo=hello world")
    );
    assert_eq!(
        validate_tracestate("a/b*c-d_e=1").as_deref(),
        Some("a/b*c-d_e=1")
    );
    for bad in [
        "",
        "   ",
        "a",
        "=1",
        "a=",
        "a=1,",
        ",a=1",
        "a=1,,b=2",
        "A=1",
        "1a=1",
        "a=1,b=2,a=3",
        "a=1=2",
        "a=x,y",
        "a=tab\tvalue",
        "a=1\nb=2",
        "a=1\rb=2",
        "a=\u{00e9}",
        "a=b=c",
        "tenant@=1",
        "@system=1",
        "Tenant@sys=1",
        "a=1;b=2",
    ] {
        assert!(
            validate_tracestate(bad).is_none(),
            "tracestate должен быть отклонён: {bad:?}"
        );
    }
    // Значение >256 байт и заголовок >512 байт отклоняются.
    let long_value = format!("a={}", "b".repeat(257));
    assert!(validate_tracestate(&long_value).is_none());
    let thirty_two = (0..32)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        validate_tracestate(&thirty_two).as_deref(),
        Some(thirty_two.as_str())
    );
    let thirty_three = format!("{thirty_two},k32=v");
    assert!(validate_tracestate(&thirty_three).is_none());
    let too_long = (0..32)
        .map(|index| format!("k{index:02}=abcdefghijkl"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(too_long.len() > 512);
    assert!(validate_tracestate(&too_long).is_none());
}

#[test]
fn baggage_validates_normalizes_and_bounds() {
    assert_eq!(
        validate_baggage("userId=alice%20smith, serverNode=DF%2028;prop=1").as_deref(),
        Some("userId=alice%20smith,serverNode=DF%2028;prop=1")
    );
    assert_eq!(validate_baggage("key=value").as_deref(), Some("key=value"));
    assert_eq!(validate_baggage("key=").as_deref(), Some("key="));
    assert_eq!(validate_baggage("a=b;flag").as_deref(), Some("a=b;flag"));
    assert_eq!(
        validate_baggage("a = b ; prop = x%2Fy ").as_deref(),
        Some("a=b;prop=x%2Fy")
    );
    assert_eq!(
        validate_baggage("a=hello%20world").as_deref(),
        Some("a=hello%20world")
    );
    for bad in [
        "",
        "   ",
        "a",
        "=b",
        "a=b,",
        ",a=b",
        "a=b,,c=d",
        "a=hello world",
        "a=%",
        "a=%2",
        "a=%ZZ",
        "a=b;",
        "a=b;;c=d",
        "a b=c",
        "a=b\nc=d",
        "a=b\rc=d",
        "a=\u{00e9}",
        "a=b;prop=%GG",
    ] {
        assert!(
            validate_baggage(bad).is_none(),
            "baggage должен быть отклонён: {bad:?}"
        );
    }
    let long = format!("a={}", "b".repeat(4096));
    assert!(long.len() > 4096);
    assert!(validate_baggage(&long).is_none());
    let too_many = (0..181)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert!(too_many.len() < 4096);
    assert!(validate_baggage(&too_many).is_none());
    let max_members = (0..180)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        validate_baggage(&max_members).as_deref(),
        Some(max_members.as_str())
    );
    // RemoteState: валидный tracestate сохраняется, невалидный baggage отбрасывается.
    let state = RemoteState::new(Some("rojo=1"), Some("a=%ZZ"));
    assert_eq!(state.tracestate(), Some("rojo=1"));
    assert_eq!(state.baggage(), None);
    assert!(!state.is_empty());
    assert!(RemoteState::new(Some("A=1"), Some("bad value")).is_empty());
    assert_eq!(RemoteState::default(), RemoteState::new(None, None));
}

#[tokio::test]
async fn trace_state_and_baggage_are_preserved_and_inherited() {
    let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    let state = RemoteState::new(Some("rojo=1, congo=2"), Some("userId=alice%20smith;prop=1"));
    assert_eq!(state.tracestate(), Some("rojo=1,congo=2"));
    assert_eq!(state.baggage(), Some("userId=alice%20smith;prop=1"));
    let with_state =
        TraceContext::from_remote_with_state(trace_id, remote_span, flags, state.clone()).unwrap();
    assert_eq!(with_state.tracestate.as_deref(), Some("rojo=1,congo=2"));
    assert_eq!(
        with_state.baggage.as_deref(),
        Some("userId=alice%20smith;prop=1")
    );
    // start_root_with_parent наследует состояние из parent-контекста.
    assert_eq!(remote_from_parent(&Some(with_state.clone())), state);
    assert_eq!(remote_from_parent(&None), RemoteState::default());

    let (root, captured) = build_test_root_remote(
        "http.request",
        7,
        Some(remote),
        state.clone(),
        true,
        1_000,
        8,
    );
    let root_ctx = root.context();
    assert_eq!(root_ctx.tracestate.as_deref(), Some("rojo=1,congo=2"));
    assert_eq!(
        root_ctx.baggage.as_deref(),
        Some("userId=alice%20smith;prop=1")
    );
    let scope_ctx = root_ctx.clone();
    let grandchild_ctx = in_context(scope_ctx, async move {
        let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
        let child_ctx = child.context();
        assert_eq!(child_ctx.tracestate, root_ctx.tracestate);
        assert_eq!(child_ctx.baggage, root_ctx.baggage);
        let grandchild = start_child_with(&child_ctx, "upstream.connect", SpanKind::Client);
        let grandchild_ctx = grandchild.context();
        assert_eq!(grandchild_ctx.tracestate.as_deref(), Some("rojo=1,congo=2"));
        assert_eq!(
            grandchild_ctx.baggage.as_deref(),
            Some("userId=alice%20smith;prop=1")
        );
        grandchild.finish();
        child.set_str("upstream.peer", "127.0.0.1:9");
        child.finish();
        grandchild_ctx
    })
    .await;
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans.len(), 3);
    assert_eq!(grandchild_ctx.tracestate.as_deref(), Some("rojo=1,congo=2"));
    // tracestate/baggage не попадают в OTLP-атрибуты.
    for span in &batches[0].spans {
        assert!(span.attributes.iter().all(|attribute| {
            !matches!(&attribute.value, AttributeValue::Str(text)
                    if text.contains("alice") || text.contains("rojo"))
        }));
    }
    // Без входящего состояния поля остаются None.
    let (root, _captured) = build_test_root("http.request", 9, None, true, 1_000, 8);
    let context = root.context();
    assert!(context.tracestate.is_none());
    assert!(context.baggage.is_none());
    drop(root);
}

#[tokio::test]
async fn tail_off_is_head_only_but_keeps_context_ids() {
    let (mut root, captured) =
        build_test_root_tail("http.request", 10, None, false, 0, 8, TraceTail::Off);
    let context = root.context();
    assert!(context.is_valid());
    assert_ne!(context.trace_id, [0; 16]);
    assert_ne!(context.span_id, [0; 8]);
    assert!(!context.sampled);
    assert_eq!(context.flags, 0);
    assert!(!root.is_recording());
    assert!(!context.is_recording());
    assert!(parse_traceparent(&context.traceparent()).is_some());
    root.set_i64("http.response.status_code", 500);
    let scope_ctx = context.clone();
    let context_for_scope = context.clone();
    let returned_ctx = in_context(scope_ctx, async move {
        // in_context с контекстом без recorder прозрачен: CURRENT не появляется.
        assert!(current().is_none());
        let mut child = start_child("ignored.child", SpanKind::Internal);
        assert!(!child.is_recording());
        child.record_error("timeout");
        child.finish_with("error");
        let explicit = start_child_with(&context_for_scope, "ignored.explicit", SpanKind::Internal);
        assert!(!explicit.is_recording());
        explicit.finish();
        context_for_scope
    })
    .await;
    assert_eq!(returned_ctx.span_id, context.span_id);
    let ignored = root.start_child("ignored.in_hand", SpanKind::Client);
    assert!(!ignored.is_recording());
    ignored.finish();
    root.set_outcome("error");
    root.finish();
    assert!(
        exported(&captured).is_empty(),
        "tail=off не экспортирует не-sampled трейсы даже при ошибке"
    );

    // Head-sampled root в tail=off записывает детей и экспортируется.
    let (root, captured) =
        build_test_root_tail("http.request", 11, None, true, 1_000, 8, TraceTail::Off);
    assert!(root.is_recording());
    let scope_ctx = root.context();
    in_context(scope_ctx, async {
        let child = start_child("recorded.child", SpanKind::Internal);
        assert!(child.is_recording());
        child.finish();
    })
    .await;
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans.len(), 2);

    // sampled=1 удалённого родителя не включает запись: решение только локальное.
    let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    let (root, captured) = build_test_root_tail(
        "http.request",
        12,
        Some(remote),
        false,
        1_000,
        8,
        TraceTail::Off,
    );
    let context = root.context();
    assert_eq!(context.trace_id, trace_id);
    assert_eq!(context.parent_span_id, Some(remote_span));
    assert!(!context.sampled);
    assert_eq!(context.flags, 0);
    assert!(!root.is_recording());
    root.finish();
    assert!(exported(&captured).is_empty());

    // Дефолтный tail=errors по-прежнему сохраняет не-sampled ошибки.
    let (mut root, captured) =
        build_test_root_tail("http.request", 13, None, false, 1_000, 8, TraceTail::Errors);
    assert!(root.is_recording());
    root.set_outcome("error");
    root.finish();
    assert_eq!(exported(&captured).len(), 1);
}

#[test]
fn inbound_sampled_flag_does_not_bypass_local_sample_rate() {
    let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    for (percent, roll, sampled) in [(0u8, 0u64, false), (1, 1, false), (1, 0, true)] {
        let raw_percent = percent.to_string();
        let cfg = trace_config_from_env(&[("NGINR_TRACE_SAMPLE_PERCENT", raw_percent.as_str())])
            .unwrap();
        assert_eq!(cfg.sample_percent, percent);
        let local = head_sampled(cfg.sample_percent, roll);
        assert_eq!(local, sampled, "percent={percent} roll={roll}");
        let (root, captured) = build_test_root_tail(
            "http.request",
            14,
            Some(remote.clone()),
            local,
            1_000,
            8,
            TraceTail::Off,
        );
        let context = root.context();
        assert_eq!(context.trace_id, trace_id);
        assert_eq!(context.parent_span_id, Some(remote_span));
        assert_eq!(context.sampled, sampled);
        assert_eq!(context.flags, u8::from(sampled));
        assert_eq!(root.is_recording(), sampled);
        root.finish();
        assert_eq!(exported(&captured).len(), if sampled { 1 } else { 0 });
    }
}

#[tokio::test]
async fn roundtrip_and_parent_child_contexts() {
    let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    let (mut root, captured) = build_test_root("http.request", 7, Some(remote), true, 1_000, 8);
    let root_ctx = root.context();
    assert_eq!(root_ctx.trace_id, trace_id);
    assert_ne!(root_ctx.span_id, remote_span);
    assert_eq!(root_ctx.parent_span_id, Some(remote_span));
    assert_eq!(root_ctx.flags, 0x01);
    assert!(root_ctx.sampled);
    assert!(root_ctx.is_recording());
    assert!(root.is_recording());
    let parsed = parse_traceparent(&root_ctx.traceparent()).unwrap();
    assert_eq!(
        (parsed.0, parsed.1, parsed.2),
        (trace_id, root_ctx.span_id, 0x01)
    );
    assert!(current().is_none());

    let root_span_id = root_ctx.span_id;
    let scope_ctx = root_ctx.clone();
    let (attempt_ctx, connect_ctx, send_ctx) = in_context(scope_ctx, async move {
        let now = current().expect("CURRENT внутри scope");
        assert_eq!(now.span_id, root_span_id);
        assert_eq!(now.trace_id, trace_id);
        // Нулевой контекст не затирает внешний CURRENT.
        let preserved = in_context(TraceContext::disabled(), async {
            current().map(|context| context.span_id)
        })
        .await;
        assert_eq!(preserved, Some(root_span_id));

        let attempt = start_child("upstream.proxy.attempt", SpanKind::Client);
        let attempt_ctx = attempt.context();
        assert_eq!(attempt_ctx.parent_span_id, Some(root_span_id));
        assert_eq!(attempt_ctx.trace_id, trace_id);
        assert_ne!(attempt_ctx.span_id, root_span_id);
        assert!(attempt_ctx.sampled);
        // Синхронный явный родитель (как в Body::poll_frame).
        let connect = attempt.start_child("upstream.connect", SpanKind::Client);
        let connect_ctx = connect.context();
        assert_eq!(connect_ctx.parent_span_id, Some(attempt_ctx.span_id));
        connect.finish();
        // Вложенный in_context: CURRENT — attempt.
        let attempt_for_scope = attempt_ctx.clone();
        let send_ctx = in_context(attempt_ctx.clone(), async move {
            let send = start_child("upstream.send_headers", SpanKind::Client);
            let context = send.context();
            assert_eq!(context.parent_span_id, Some(attempt_for_scope.span_id));
            assert_eq!(current().unwrap().span_id, attempt_for_scope.span_id);
            send.finish();
            context
        })
        .await;
        attempt.finish();
        (attempt_ctx, connect_ctx, send_ctx)
    })
    .await;
    assert!(current().is_none());
    root.set_outcome("complete");
    root.finish();

    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    let spans = &batches[0].spans;
    assert_eq!(spans.len(), 4);
    let root_data = spans.iter().find(|s| s.name == "http.request").unwrap();
    let attempt = spans
        .iter()
        .find(|s| s.name == "upstream.proxy.attempt")
        .unwrap();
    let connect = spans.iter().find(|s| s.name == "upstream.connect").unwrap();
    let send = spans
        .iter()
        .find(|s| s.name == "upstream.send_headers")
        .unwrap();
    assert_eq!(root_data.span_id, root_span_id);
    assert_eq!(root_data.parent_span_id, Some(remote_span));
    assert_eq!(root_data.trace_flags, 0x01);
    assert_eq!(attempt.parent_span_id, Some(root_span_id));
    assert_eq!(attempt.span_id, attempt_ctx.span_id);
    assert_eq!(attempt.kind, SpanKind::Client);
    assert_eq!(connect.parent_span_id, Some(attempt_ctx.span_id));
    assert_eq!(connect.span_id, connect_ctx.span_id);
    assert_eq!(send.parent_span_id, Some(attempt_ctx.span_id));
    assert_eq!(send.span_id, send_ctx.span_id);
    assert_ne!(connect_ctx.span_id, send_ctx.span_id);
    assert!(spans.iter().all(|span| span.trace_id == trace_id));
}

#[test]
fn sampling_and_should_export_are_deterministic() {
    assert!(!head_sampled(0, 0));
    assert!(head_sampled(1, 0));
    assert!(!head_sampled(1, 1));
    assert!(head_sampled(50, 49));
    assert!(!head_sampled(50, 50));
    assert!(head_sampled(99, 98));
    assert!(!head_sampled(99, 99));
    assert!(head_sampled(100, 12_345));

    let slow = 1_000;
    assert!(should_export(true, "complete", 0, slow));
    assert!(!should_export(false, "complete", 999, slow));
    assert!(should_export(false, "complete", 1_000, slow));
    assert!(should_export(false, "complete", 5_000, slow));
    assert!(should_export(false, "error", 0, slow));
    assert!(should_export(false, "aborted", 0, slow));
    assert!(should_export(false, "timeout", 1, slow));
    assert!(!should_export(false, "", 1, slow));
    assert!(should_export(false, "complete", 0, 0));
}

#[test]
fn root_finish_and_drop_export_outcomes() {
    // Head-sampled complete.
    let (root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans.len(), 1);
    let data = &batches[0].spans[0];
    assert_eq!(data.outcome, "complete");
    assert_eq!(data.kind, SpanKind::Server);
    assert!(matches!(
        attr(data, "request_id"),
        Some(AttributeValue::Int(7))
    ));
    assert!(attr(data, "outcome").is_none());
    assert!(data.end_unix_nanos >= data.start_unix_nanos);

    // set_outcome + finish сохраняет исход.
    let (mut root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
    root.set_outcome("error");
    root.finish();
    assert_eq!(exported(&captured)[0].spans[0].outcome, "error");

    // finish_with перекрывает ранее заданный исход.
    let (mut root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
    root.set_outcome("complete");
    root.finish_with("error");
    assert_eq!(exported(&captured)[0].spans[0].outcome, "error");

    // Drop незавершённого — ровно один aborted (даже если исход был задан).
    let (mut root, captured) = build_test_root("http.request", 7, None, true, 1_000, 8);
    root.set_outcome("error");
    drop(root);
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans.len(), 1);
    assert_eq!(batches[0].spans[0].outcome, "aborted");

    // Не sampled, complete и быстро — не экспортируется.
    let (root, captured) = build_test_root("http.request", 8, None, false, 1_000, 8);
    root.finish();
    assert!(exported(&captured).is_empty());

    // Не sampled, но error — tail-сохранение.
    let (mut root, captured) = build_test_root("http.request", 8, None, false, 1_000, 8);
    root.set_outcome("error");
    root.finish();
    assert_eq!(exported(&captured).len(), 1);
    assert_eq!(exported(&captured)[0].spans[0].outcome, "error");

    // Не sampled, но Drop/aborted — тоже экспортируется.
    let (root, captured) = build_test_root("http.request", 8, None, false, 1_000, 8);
    drop(root);
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans[0].outcome, "aborted");

    // Медленный: порог 0 => любой трейс считается медленным.
    let (root, captured) = build_test_root("http.request", 8, None, false, 0, 8);
    root.finish();
    assert_eq!(exported(&captured).len(), 1);
}

#[tokio::test]
async fn server_error_status_is_exported_even_when_complete() {
    let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
    root.set_i64("http.response.status_code", 502);
    root.set_outcome("complete");
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    let value: Value = serde_json::from_slice(&otlp_json(&batches, "svc")).unwrap();
    let span = &value["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert_eq!(span["status"]["code"], 2);

    // 4xx и посторонние ключи не считаются ошибкой для tail-сэмплирования.
    let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
    root.set_i64("http.response.status_code", 404);
    root.finish();
    assert!(exported(&captured).is_empty());
    let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
    root.set_i64("status", 503);
    root.finish();
    assert!(exported(&captured).is_empty());
    // Историческое имя атрибута тоже понимаем.
    let (mut root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
    root.set_i64("http.status_code", 500);
    root.finish();
    assert_eq!(exported(&captured).len(), 1);
    // Атрибут ребёнка не влияет на решение по root.
    let (root, captured) = build_test_root("http.request", 21, None, false, 1_000, 8);
    let scope = root.context();
    in_context(scope, async {
        let mut child = start_child("child", SpanKind::Client);
        child.set_i64("http.response.status_code", 503);
        child.finish();
    })
    .await;
    root.finish();
    assert!(exported(&captured).is_empty());
}

#[tokio::test]
async fn unfinished_children_are_recorded_as_aborted_once() {
    let (root, captured) = build_test_root("http.request", 1, None, true, 1_000, 8);
    let scope = root.context();
    let root_span_id = scope.span_id;
    in_context(scope, async {
        let mut finished = start_child("finished", SpanKind::Internal);
        finished.set_str("side", "ok");
        finished.finish();
        let abandoned = start_child("abandoned", SpanKind::Client);
        drop(abandoned);
        let mut error = start_child("failed", SpanKind::Client);
        error.record_error("timeout");
        error.finish();
    })
    .await;
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    let spans = &batches[0].spans;
    assert_eq!(spans.len(), 4);
    let finished = spans.iter().find(|s| s.name == "finished").unwrap();
    assert_eq!(finished.outcome, "complete");
    assert_eq!(
        attr(finished, "side"),
        Some(&AttributeValue::Str("ok".into()))
    );
    let abandoned = spans.iter().find(|s| s.name == "abandoned").unwrap();
    assert_eq!(abandoned.outcome, "aborted");
    let failed = spans.iter().find(|s| s.name == "failed").unwrap();
    assert_eq!(failed.outcome, "error");
    assert_eq!(attr(failed, "error"), Some(&AttributeValue::Bool(true)));
    assert_eq!(
        attr(failed, "error.kind"),
        Some(&AttributeValue::Str("timeout".into()))
    );
    assert_eq!(abandoned.parent_span_id, Some(root_span_id));
    // Ровно по одному span на имя — Drop не записал abandoned дважды.
    assert_eq!(spans.iter().filter(|s| s.name == "abandoned").count(), 1);
}

#[tokio::test]
async fn recorder_bounds_spans_and_exports_late_children() {
    let dropped_before = stats().dropped_spans;
    let (root, captured) = build_test_root("http.request", 3, None, true, 1_000, 3);
    let scope = root.context();
    in_context(scope, async {
        for index in 0..4 {
            let mut child = start_child("child", SpanKind::Internal);
            child.set_i64("attempt", index);
            child.finish();
        }
    })
    .await;
    root.finish();
    {
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        let spans = &batches[0].spans;
        // Лимит 3 включает root: root + два первых ребёнка.
        assert_eq!(spans.len(), 3);
        assert_eq!(batches[0].dropped_spans, 2);
        let indices: Vec<i64> = spans
            .iter()
            .filter_map(|span| match attr(span, "attempt") {
                Some(AttributeValue::Int(index)) => Some(*index),
                _ => None,
            })
            .collect();
        assert_eq!(indices, vec![0, 1]);
    }
    assert_eq!(stats().dropped_spans - dropped_before, 2);

    // Поздний ребёнок после root.finish => отдельная пачка с тем же trace_id.
    let (root, captured) = build_test_root("http.request", 4, None, true, 1_000, 8);
    let scope = root.context();
    let root_span_id = scope.span_id;
    let trace_id = scope.trace_id;
    root.finish();
    assert_eq!(exported(&captured).len(), 1);
    in_context(scope.clone(), async {
        let mut late = start_child("background.task", SpanKind::Internal);
        late.set_bool("background", true);
        late.finish();
    })
    .await;
    let late_direct = start_child_with(&scope, "background.direct", SpanKind::Internal);
    late_direct.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 3);
    for batch in &batches[1..] {
        assert_eq!(batch.spans.len(), 1);
        let late = &batch.spans[0];
        assert_eq!(late.trace_id, trace_id);
        assert_eq!(late.parent_span_id, Some(root_span_id));
        assert!(matches!(late.name, "background.task" | "background.direct"));
    }

    // Если root не был экспортирован, поздние дети отбрасываются.
    let (root, captured) = build_test_root("http.request", 5, None, false, 1_000, 8);
    let scope = root.context();
    root.finish();
    in_context(scope.clone(), async {
        let late = start_child("late", SpanKind::Internal);
        late.finish();
    })
    .await;
    let late = start_child_with(&scope, "late.direct", SpanKind::Internal);
    late.finish();
    assert!(exported(&captured).is_empty());
}

#[tokio::test]
async fn otlp_json_matches_otlp_http_shape() {
    let remote_line = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
    let (trace_id, remote_span, flags) = parse_traceparent(remote_line).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    let (mut root, captured) = build_test_root("http.request", 42, Some(remote), false, 1_000, 8);
    let root_ctx = root.context();
    assert!(!root_ctx.sampled);
    assert_eq!(root_ctx.flags, 0);
    root.set_str("http.request.method", "GET");
    root.set_i64("http.response.status_code", 502);
    root.set_bool("background", true);
    root.record_error("upstream_reset");
    let scope = root.context();
    in_context(scope, async {
        let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
        child.set_str("upstream.peer", "127.0.0.1:9000");
        child.set_i64("http.response.status_code", 502);
        child.set_bool("reused_connection", false);
        child.set_str("domain", "a\"b\\c");
        child.finish_with("timeout");
    })
    .await;
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans.len(), 2);

    let bytes = otlp_json(&batches, "my-service");
    let value: Value = serde_json::from_slice(&bytes).unwrap();
    let resource_spans = value["resourceSpans"].as_array().unwrap();
    assert_eq!(resource_spans.len(), 1);
    let resource_attrs = resource_spans[0]["resource"]["attributes"]
        .as_array()
        .unwrap();
    assert!(resource_attrs
        .iter()
        .any(|a| a["key"] == "service.name" && a["value"]["stringValue"] == "my-service"));
    let scopes = resource_spans[0]["scopeSpans"].as_array().unwrap();
    assert_eq!(scopes.len(), 1);
    assert_eq!(scopes[0]["scope"]["name"], "nginr");
    assert_eq!(scopes[0]["scope"]["version"], env!("CARGO_PKG_VERSION"));
    let spans = scopes[0]["spans"].as_array().unwrap();
    assert_eq!(spans.len(), 2);
    let root_json = spans.iter().find(|s| s["name"] == "http.request").unwrap();
    let child_json = spans
        .iter()
        .find(|s| s["name"] == "upstream.proxy.attempt")
        .unwrap();
    assert_eq!(root_json["traceId"], hex(&trace_id));
    assert_eq!(root_json["traceId"].as_str().unwrap().len(), 32);
    assert_eq!(root_json["spanId"], hex(&root_ctx.span_id));
    assert_eq!(root_json["spanId"].as_str().unwrap().len(), 16);
    assert_eq!(root_json["parentSpanId"], hex(&remote_span));
    assert_eq!(root_json["kind"], 2);
    assert_eq!(child_json["kind"], 3);
    assert_eq!(child_json["traceId"], hex(&trace_id));
    assert_eq!(child_json["parentSpanId"], hex(&root_ctx.span_id));
    assert_eq!(child_json["flags"], 0);
    let start = root_json["startTimeUnixNano"].as_str().unwrap();
    let end = root_json["endTimeUnixNano"].as_str().unwrap();
    assert!(start.parse::<u64>().unwrap() > 0);
    assert!(end.parse::<u64>().unwrap() >= start.parse::<u64>().unwrap());
    assert_eq!(root_json["status"]["code"], 2);
    assert_eq!(root_json["status"]["message"], "error");
    assert_eq!(child_json["status"]["code"], 2);
    assert_eq!(child_json["status"]["message"], "timeout");

    let attrs = root_json["attributes"].as_array().unwrap();
    let find = |attrs: &Vec<Value>, key: &str| {
        attrs
            .iter()
            .find(|attribute| attribute["key"] == key)
            .cloned()
    };
    assert_eq!(
        find(attrs, "request_id").unwrap()["value"]["intValue"],
        "42"
    );
    assert_eq!(
        find(attrs, "http.response.status_code").unwrap()["value"]["intValue"],
        "502"
    );
    assert_eq!(
        find(attrs, "background").unwrap()["value"]["boolValue"],
        true
    );
    assert_eq!(
        find(attrs, "http.request.method").unwrap()["value"]["stringValue"],
        "GET"
    );
    assert_eq!(
        find(attrs, "outcome").unwrap()["value"]["stringValue"],
        "error"
    );
    assert!(find(attrs, "duration_ms").unwrap()["value"]["intValue"]
        .as_str()
        .unwrap()
        .parse::<u64>()
        .is_ok());
    assert_eq!(attrs.iter().filter(|a| a["key"] == "outcome").count(), 1);
    assert_eq!(
        attrs.iter().filter(|a| a["key"] == "duration_ms").count(),
        1
    );
    let child_attrs = child_json["attributes"].as_array().unwrap();
    assert_eq!(
        find(child_attrs, "domain").unwrap()["value"]["stringValue"],
        "a\"b\\c"
    );
    assert_eq!(
        find(child_attrs, "reused_connection").unwrap()["value"]["boolValue"],
        false
    );
    assert_eq!(
        find(child_attrs, "upstream.peer").unwrap()["value"]["stringValue"],
        "127.0.0.1:9000"
    );
    assert_eq!(
        find(child_attrs, "outcome").unwrap()["value"]["stringValue"],
        "timeout"
    );

    // Root без родителя: parentSpanId отсутствует, complete => OK, kind=2.
    let (root, captured) = build_test_root("http.request", 43, None, true, 1_000, 8);
    root.finish();
    let ok_batches = exported(&captured);
    let ok_value: Value = serde_json::from_slice(&otlp_json(&ok_batches, "svc")).unwrap();
    let ok_span = &ok_value["resourceSpans"][0]["scopeSpans"][0]["spans"][0];
    assert!(ok_span.get("parentSpanId").is_none());
    assert_eq!(ok_span["status"]["code"], 1);
    assert_eq!(ok_span["kind"], 2);
    assert_eq!(
        ok_span["attributes"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|a| a["key"] == "outcome")
            .count(),
        1
    );
    // Несколько пачек => несколько resourceSpans.
    let mut all = batches.clone();
    all.extend(ok_batches);
    let combined: Value = serde_json::from_slice(&otlp_json(&all, "svc")).unwrap();
    assert_eq!(combined["resourceSpans"].as_array().unwrap().len(), 2);
    // Пустой набор => пустой resourceSpans, валидный JSON.
    let empty: Value = serde_json::from_slice(&otlp_json(&[], "svc")).unwrap();
    assert_eq!(empty["resourceSpans"].as_array().unwrap().len(), 0);
}

/// Значение protobuf-поля, декодированное маленьким тестовым декодером.
#[derive(Debug, Clone, PartialEq)]
enum PB {
    Varint(u64),
    Fixed64(u64),
    Fixed32(u32),
    Bytes(Vec<u8>),
}

#[derive(Debug, Clone, PartialEq)]
enum PBValue {
    Str(String),
    Bool(bool),
    Int(i64),
}

fn pb_read_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let mut value = 0u64;
    for (index, &byte) in bytes.iter().enumerate() {
        assert!(index < 10, "varint длиннее 10 байт");
        value |= u64::from(byte & 0x7f) << (7 * index);
        if byte & 0x80 == 0 {
            return Some((value, &bytes[index + 1..]));
        }
    }
    None
}

/// Полный wire-decode сообщения в список (field_number, value).
fn pb_fields(mut bytes: &[u8]) -> Vec<(u32, PB)> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let (tag, rest) = pb_read_varint(bytes).expect("tag");
        bytes = rest;
        let field = (tag >> 3) as u32;
        let value = match tag & 0x07 {
            0 => {
                let (value, rest) = pb_read_varint(bytes).expect("varint");
                bytes = rest;
                PB::Varint(value)
            }
            1 => {
                assert!(bytes.len() >= 8, "усечённое fixed64");
                let value = u64::from_le_bytes(bytes[..8].try_into().unwrap());
                bytes = &bytes[8..];
                PB::Fixed64(value)
            }
            2 => {
                let (len, rest) = pb_read_varint(bytes).expect("length");
                bytes = rest;
                let len = usize::try_from(len).expect("длина помещается в usize");
                assert!(bytes.len() >= len, "усечённое length-delimited поле");
                let value = bytes[..len].to_vec();
                bytes = &bytes[len..];
                PB::Bytes(value)
            }
            5 => {
                assert!(bytes.len() >= 4, "усечённое fixed32");
                let value = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                bytes = &bytes[4..];
                PB::Fixed32(value)
            }
            other => panic!("неожиданный wire type {other}"),
        };
        fields.push((field, value));
    }
    fields
}

fn pb_bytes(fields: &[(u32, PB)], field: u32) -> Vec<&[u8]> {
    fields
        .iter()
        .filter(|(number, _)| *number == field)
        .filter_map(|(_, value)| match value {
            PB::Bytes(bytes) => Some(bytes.as_slice()),
            _ => None,
        })
        .collect()
}

fn pb_first_bytes(fields: &[(u32, PB)], field: u32) -> &[u8] {
    let all = pb_bytes(fields, field);
    assert_eq!(all.len(), 1, "ожидалось ровно одно поле {field}");
    all[0]
}

fn pb_str(fields: &[(u32, PB)], field: u32) -> String {
    String::from_utf8(pb_first_bytes(fields, field).to_vec()).expect("UTF-8 в строковом поле")
}

fn pb_varint(fields: &[(u32, PB)], field: u32) -> Option<u64> {
    fields
        .iter()
        .find(|(number, _)| *number == field)
        .and_then(|(_, value)| match value {
            PB::Varint(number) => Some(*number),
            _ => None,
        })
}

fn pb_fixed64(fields: &[(u32, PB)], field: u32) -> Option<u64> {
    fields
        .iter()
        .find(|(number, _)| *number == field)
        .and_then(|(_, value)| match value {
            PB::Fixed64(number) => Some(*number),
            _ => None,
        })
}

fn pb_fixed32(fields: &[(u32, PB)], field: u32) -> Option<u32> {
    fields
        .iter()
        .find(|(number, _)| *number == field)
        .and_then(|(_, value)| match value {
            PB::Fixed32(number) => Some(*number),
            _ => None,
        })
}

/// AnyValue: string_value=1, bool_value=2, int_value=3.
fn pb_any_value(bytes: &[u8]) -> PBValue {
    let fields = pb_fields(bytes);
    if let Some(text) = pb_bytes(&fields, 1).first() {
        PBValue::Str(String::from_utf8(text.to_vec()).expect("UTF-8 AnyValue.string_value"))
    } else if let Some(flag) = pb_varint(&fields, 2) {
        PBValue::Bool(flag != 0)
    } else if let Some(number) = pb_varint(&fields, 3) {
        PBValue::Int(number as i64)
    } else {
        panic!("неизвестный AnyValue: {fields:?}");
    }
}

/// Все KeyValue-атрибуты repeated-поля `field` в виде (key, value).
fn pb_attrs(fields: &[(u32, PB)], field: u32) -> Vec<(String, PBValue)> {
    pb_bytes(fields, field)
        .into_iter()
        .map(|bytes| {
            let entry = pb_fields(bytes);
            (pb_str(&entry, 1), pb_any_value(pb_first_bytes(&entry, 2)))
        })
        .collect()
}

fn pb_attr(attrs: &[(String, PBValue)], key: &str) -> Option<PBValue> {
    attrs
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value.clone())
}

#[tokio::test]
async fn otlp_protobuf_encodes_resource_scope_and_span_fields() {
    // ВАЖНО: актуальный opentelemetry-proto: Status.message=2, Status.code=3
    // (поле 1 зарезервировано), а не code=1.
    let remote_line = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-00";
    let (trace_id, remote_span, flags) = parse_traceparent(remote_line).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    let (mut root, captured) = build_test_root("http.request", 42, Some(remote), false, 1_000, 8);
    let root_ctx = root.context();
    root.set_str("http.request.method", "GET");
    root.set_i64("http.response.status_code", 502);
    root.set_bool("background", true);
    // Пользовательские outcome/duration_ms должны игнорироваться.
    root.set_str("outcome", "user-outcome");
    root.set_i64("duration_ms", 777_777);
    root.record_error("upstream_reset");
    let scope = root.context();
    in_context(scope, async {
        let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
        child.set_str("upstream.peer", "127.0.0.1:9000");
        child.set_i64("http.response.status_code", 502);
        child.set_bool("reused_connection", false);
        child.set_bool("background", false);
        child.set_i64("attempt", -5);
        child.set_str("domain", "a\"b\\c");
        child.finish_with("timeout");
    })
    .await;
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    let spans = &batches[0].spans;
    assert_eq!(spans.len(), 2);
    let root_data = spans.iter().find(|s| s.name == "http.request").unwrap();
    let child_data = spans
        .iter()
        .find(|s| s.name == "upstream.proxy.attempt")
        .unwrap();

    let wire = otlp_protobuf(&batches, "my-service");
    let request = pb_fields(&wire);
    assert_eq!(request.len(), 1);
    assert_eq!(request[0].0, 1);
    let resource_spans = pb_bytes(&request, 1);
    assert_eq!(resource_spans.len(), 1);
    let rs = pb_fields(resource_spans[0]);
    assert!(
        rs.iter().all(|(field, _)| matches!(field, 1 | 2)),
        "ResourceSpans содержит только resource и scope_spans: {rs:?}"
    );
    // Resource.attributes -> service.name (кастомное имя).
    let resource = pb_fields(pb_first_bytes(&rs, 1));
    assert_eq!(
        pb_attrs(&resource, 1),
        vec![(
            "service.name".to_string(),
            PBValue::Str("my-service".to_string())
        )]
    );
    // ScopeSpans: scope (name/version) + spans.
    let scope_spans = pb_fields(pb_first_bytes(&rs, 2));
    assert!(scope_spans.iter().all(|(field, _)| matches!(field, 1 | 2)));
    let scope_fields = pb_fields(pb_first_bytes(&scope_spans, 1));
    assert_eq!(pb_str(&scope_fields, 1), "nginr");
    assert_eq!(pb_str(&scope_fields, 2), env!("CARGO_PKG_VERSION"));
    assert_eq!(scope_fields.len(), 2);
    let encoded_spans = pb_bytes(&scope_spans, 2);
    assert_eq!(encoded_spans.len(), 2);
    let decoded: Vec<Vec<(u32, PB)>> = encoded_spans.iter().map(|bytes| pb_fields(bytes)).collect();
    let root_pb = decoded
        .iter()
        .find(|fields| pb_str(fields, 5) == "http.request")
        .unwrap();
    let child_pb = decoded
        .iter()
        .find(|fields| pb_str(fields, 5) == "upstream.proxy.attempt")
        .unwrap();

    // Сырые байты идентификаторов: trace_id 16, span_id 8, parent 8.
    assert_eq!(pb_first_bytes(root_pb, 1), &trace_id[..]);
    assert_eq!(pb_first_bytes(root_pb, 1).len(), 16);
    assert_eq!(pb_first_bytes(root_pb, 2), &root_ctx.span_id[..]);
    assert_eq!(pb_first_bytes(root_pb, 2).len(), 8);
    assert_eq!(pb_first_bytes(root_pb, 4), &remote_span[..]);
    assert_eq!(pb_first_bytes(root_pb, 4).len(), 8);
    assert_eq!(pb_first_bytes(child_pb, 1), &trace_id[..]);
    assert_eq!(pb_first_bytes(child_pb, 4), &root_ctx.span_id[..]);
    assert_ne!(pb_first_bytes(child_pb, 2), &root_ctx.span_id[..]);
    assert_eq!(pb_first_bytes(child_pb, 2).len(), 8);
    // trace_state пуст и не сериализуется.
    for fields in [root_pb, child_pb] {
        assert!(pb_bytes(fields, 3).is_empty());
        assert!(fields.iter().all(|(field, _)| !(10..=14).contains(field)));
    }
    // Имена, kind (root Server=2, child Client=3), времена fixed64.
    assert_eq!(pb_str(root_pb, 5), "http.request");
    assert_eq!(pb_str(child_pb, 5), "upstream.proxy.attempt");
    assert_eq!(pb_varint(root_pb, 6), Some(2));
    assert_eq!(pb_varint(child_pb, 6), Some(3));
    assert_eq!(pb_fixed64(root_pb, 7), Some(root_data.start_unix_nanos));
    assert_eq!(pb_fixed64(root_pb, 8), Some(root_data.end_unix_nanos));
    assert!(root_data.end_unix_nanos >= root_data.start_unix_nanos);
    assert_eq!(pb_fixed64(child_pb, 7), Some(child_data.start_unix_nanos));
    assert_eq!(pb_fixed64(child_pb, 8), Some(child_data.end_unix_nanos));
    assert_ne!(root_data.start_unix_nanos, 0);
    // trace_flags как fixed32 (unsampled => 0).
    assert_eq!(pb_fixed32(root_pb, 16), Some(0));
    assert_eq!(pb_fixed32(child_pb, 16), Some(0));
    // Status submessage: message=2, code=3.
    let root_status = pb_fields(pb_first_bytes(root_pb, 15));
    assert_eq!(pb_varint(&root_status, 3), Some(2));
    assert_eq!(pb_str(&root_status, 2), "error");
    assert_eq!(root_status.len(), 2);
    let child_status = pb_fields(pb_first_bytes(child_pb, 15));
    assert_eq!(pb_varint(&child_status, 3), Some(2));
    assert_eq!(pb_str(&child_status, 2), "timeout");
    assert_eq!(child_status.len(), 2);
    // Атрибуты спанов: String/Int/Bool + канонические outcome/duration_ms.
    let root_attrs = pb_attrs(root_pb, 9);
    assert_eq!(pb_attr(&root_attrs, "request_id"), Some(PBValue::Int(42)));
    assert_eq!(
        pb_attr(&root_attrs, "http.request.method"),
        Some(PBValue::Str("GET".to_string()))
    );
    assert_eq!(
        pb_attr(&root_attrs, "http.response.status_code"),
        Some(PBValue::Int(502))
    );
    assert_eq!(
        pb_attr(&root_attrs, "background"),
        Some(PBValue::Bool(true))
    );
    assert_eq!(pb_attr(&root_attrs, "error"), Some(PBValue::Bool(true)));
    assert_eq!(
        pb_attr(&root_attrs, "error.kind"),
        Some(PBValue::Str("upstream_reset".to_string()))
    );
    assert_eq!(
        pb_attr(&root_attrs, "outcome"),
        Some(PBValue::Str("error".to_string()))
    );
    assert_eq!(
        pb_attr(&root_attrs, "duration_ms"),
        Some(PBValue::Int(root_data.duration_ms as i64))
    );
    assert_eq!(
        root_attrs
            .iter()
            .filter(|(key, _)| key == "outcome")
            .count(),
        1
    );
    assert_eq!(
        root_attrs
            .iter()
            .filter(|(key, _)| key == "duration_ms")
            .count(),
        1
    );
    assert!(!root_attrs
        .iter()
        .any(|(_, value)| *value == PBValue::Str("user-outcome".to_string())));

    let child_attrs = pb_attrs(child_pb, 9);
    assert_eq!(
        pb_attr(&child_attrs, "upstream.peer"),
        Some(PBValue::Str("127.0.0.1:9000".to_string()))
    );
    assert_eq!(
        pb_attr(&child_attrs, "http.response.status_code"),
        Some(PBValue::Int(502))
    );
    assert_eq!(
        pb_attr(&child_attrs, "reused_connection"),
        Some(PBValue::Bool(false))
    );
    assert_eq!(
        pb_attr(&child_attrs, "background"),
        Some(PBValue::Bool(false))
    );
    assert_eq!(pb_attr(&child_attrs, "attempt"), Some(PBValue::Int(-5)));
    assert_eq!(
        pb_attr(&child_attrs, "domain"),
        Some(PBValue::Str("a\"b\\c".to_string()))
    );
    assert_eq!(
        pb_attr(&child_attrs, "outcome"),
        Some(PBValue::Str("timeout".to_string()))
    );
    assert_eq!(
        pb_attr(&child_attrs, "duration_ms"),
        Some(PBValue::Int(child_data.duration_ms as i64))
    );
    assert_eq!(
        child_attrs
            .iter()
            .filter(|(key, _)| key == "outcome")
            .count(),
        1
    );

    // Root без родителя, head-sampled, complete: parentSpanId отсутствует,
    // flags=1, kind=2, Status.code=1 без message.
    let (root, captured) = build_test_root("http.request", 43, None, true, 1_000, 8);
    root.finish();
    let ok_batches = exported(&captured);
    let ok_wire = otlp_protobuf(&ok_batches, "svc");
    let ok_request = pb_fields(&ok_wire);
    assert_eq!(pb_bytes(&ok_request, 1).len(), 1);
    let ok_rs = pb_fields(pb_first_bytes(&ok_request, 1));
    let ok_resource = pb_fields(pb_first_bytes(&ok_rs, 1));
    assert_eq!(
        pb_attrs(&ok_resource, 1),
        vec![("service.name".to_string(), PBValue::Str("svc".to_string()))]
    );
    let ok_scope = pb_fields(pb_first_bytes(&ok_rs, 2));
    let ok_spans = pb_bytes(&ok_scope, 2);
    assert_eq!(ok_spans.len(), 1);
    let ok_span = pb_fields(ok_spans[0]);
    assert!(pb_bytes(&ok_span, 4).is_empty());
    assert_eq!(pb_fixed32(&ok_span, 16), Some(1));
    assert_eq!(pb_varint(&ok_span, 6), Some(2));
    let ok_status = pb_fields(pb_first_bytes(&ok_span, 15));
    assert_eq!(pb_varint(&ok_status, 3), Some(1));
    assert!(pb_bytes(&ok_status, 2).is_empty());
    assert_eq!(pb_str(&ok_span, 5), "http.request");
    assert_eq!(
        pb_attr(&pb_attrs(&ok_span, 9), "outcome"),
        Some(PBValue::Str("complete".to_string()))
    );

    // Несколько пачек => несколько ResourceSpans верхнего уровня.
    let mut all = batches.clone();
    all.extend(ok_batches.clone());
    let combined = pb_fields(&otlp_protobuf(&all, "svc"));
    assert_eq!(pb_bytes(&combined, 1).len(), 2);
    // Пустой вход и пачка без спанов не дают ни одного поля.
    assert!(otlp_protobuf(&[], "svc").is_empty());
    assert!(otlp_protobuf(
        &[TraceBatch {
            spans: Vec::new(),
            dropped_spans: 3
        }],
        "svc"
    )
    .is_empty());
    // dropped_spans — диагностический счётчик, в провод не кодируется.
    let mut with_dropped = ok_batches.clone();
    with_dropped[0].dropped_spans = 99;
    assert_eq!(otlp_protobuf(&with_dropped, "svc"), ok_wire);
    // JSON-формат по умолчанию остался прежним и не смешивается с protobuf.
    let json_bytes = otlp_json(&ok_batches, "svc");
    assert_eq!(json_bytes.first(), Some(&b'{'));
    let json_value: Value = serde_json::from_slice(&json_bytes).unwrap();
    assert_eq!(
        json_value["resourceSpans"][0]["scopeSpans"][0]["spans"][0]["name"],
        "http.request"
    );
    assert_ne!(ok_wire, json_bytes);
}

#[test]
fn config_parses_env_and_clamps_values() {
    fn lookup<'a>(
        pairs: &'a [(&'a str, &'a str)],
    ) -> impl Fn(&str) -> Result<Option<String>, String> + 'a {
        move |name| {
            Ok(pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_string()))
        }
    }
    let cfg = TraceConfig::parse(lookup(&[])).unwrap();
    assert_eq!(cfg.sample_percent, 0);
    assert!(!cfg.enabled());
    assert_eq!(cfg.slow_ms, 1_000);
    assert_eq!(cfg.max_spans_per_trace, 64);
    assert_eq!(cfg.queue_capacity, 1024);
    assert_eq!(cfg.batch_spans, 64);
    assert_eq!(cfg.batch_interval, Duration::from_millis(100));
    assert_eq!(cfg.timeout, Duration::from_millis(2_000));
    assert_eq!(cfg.endpoint, None);
    assert_eq!(cfg.service_name, "nginr");
    assert_eq!(cfg.protocol, TraceProtocol::Json);
    assert_eq!(cfg.tail, TraceTail::Errors);
    assert_eq!(TraceConfig::default().endpoint, None);
    assert_eq!(TraceConfig::default().protocol, TraceProtocol::Json);
    assert_eq!(TraceConfig::default().tail, TraceTail::Errors);
    assert_eq!(TraceConfig::default().batch_spans, 64);
    assert_eq!(
        TraceConfig::default().batch_interval,
        Duration::from_millis(100)
    );

    let cfg = TraceConfig::parse(lookup(&[
        ("NGINR_TRACE_SAMPLE_PERCENT", "25"),
        ("NGINR_TRACE_SLOW_MS", "500"),
        ("NGINR_TRACE_MAX_SPANS_PER_TRACE", "4"),
        ("NGINR_TRACE_QUEUE_CAPACITY", "1"),
        ("NGINR_TRACE_BATCH_SPANS", "7"),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", "2500"),
        ("NGINR_TRACE_TIMEOUT_MS", "0"),
        ("NGINR_TRACE_ENDPOINT", "http://127.0.0.1:4318"),
        ("NGINR_TRACE_SERVICE_NAME", " api "),
        ("NGINR_TRACE_PROTOCOL", "protobuf"),
        ("NGINR_TRACE_TAIL", "off"),
    ]))
    .unwrap();
    assert_eq!(cfg.sample_percent, 25);
    assert!(cfg.enabled());
    assert_eq!(cfg.slow_ms, 500);
    assert_eq!(cfg.max_spans_per_trace, 4);
    assert_eq!(cfg.queue_capacity, 16);
    assert_eq!(cfg.batch_spans, 7);
    assert_eq!(cfg.batch_interval, Duration::from_millis(2_500));
    assert_eq!(cfg.timeout, Duration::from_millis(1));
    assert_eq!(cfg.service_name, "api");
    assert_eq!(cfg.protocol, TraceProtocol::Protobuf);
    assert_eq!(cfg.tail, TraceTail::Off);
    let endpoint = cfg.endpoint.unwrap();
    assert_eq!(
        endpoint,
        TraceEndpoint {
            https: false,
            host: "127.0.0.1".into(),
            port: 4318,
            path: "/v1/traces".into()
        }
    );
    assert_eq!(endpoint.host_header(), "127.0.0.1:4318");

    let endpoint = TraceEndpoint::parse("HTTPS://collector.example/otlp/v1/traces?x=1").unwrap();
    assert_eq!(
        endpoint,
        TraceEndpoint {
            https: true,
            host: "collector.example".into(),
            port: 443,
            path: "/otlp/v1/traces?x=1".into()
        }
    );
    assert_eq!(endpoint.host_header(), "collector.example");
    let v6 = TraceEndpoint::parse("http://[::1]:4318").unwrap();
    assert_eq!(v6.host, "::1");
    assert_eq!(v6.host_header(), "[::1]:4318");
    let query = TraceEndpoint::parse("http://example:4318?foo=bar").unwrap();
    assert_eq!(query.path, "/?foo=bar");

    let cfg = TraceConfig::parse(lookup(&[
        ("NGINR_TRACE_SAMPLE_PERCENT", "1"),
        ("NGINR_TRACE_MAX_SPANS_PER_TRACE", "999999"),
        ("NGINR_TRACE_QUEUE_CAPACITY", "999999"),
        ("NGINR_TRACE_TIMEOUT_MS", "999999999"),
    ]))
    .unwrap();
    assert_eq!(cfg.max_spans_per_trace, 4_096);
    assert_eq!(cfg.queue_capacity, 65_536);
    assert_eq!(cfg.timeout, Duration::from_millis(600_000));
    let cfg = TraceConfig::parse(lookup(&[
        ("NGINR_TRACE_BATCH_SPANS", "0"),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", "0"),
    ]))
    .unwrap();
    assert_eq!(cfg.batch_spans, 1);
    assert_eq!(cfg.batch_interval, Duration::from_millis(10));
    let cfg = TraceConfig::parse(lookup(&[
        ("NGINR_TRACE_BATCH_SPANS", "999999"),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", "999999999"),
    ]))
    .unwrap();
    assert_eq!(cfg.batch_spans, 256);
    assert_eq!(cfg.batch_interval, Duration::from_millis(60_000));
    let cfg = TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "100")])).unwrap();
    assert_eq!(cfg.sample_percent, 100);
    assert!(cfg.enabled());
    assert_eq!(
        TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "json")]))
            .unwrap()
            .protocol,
        TraceProtocol::Json
    );
    assert_eq!(TraceProtocol::parse("json"), Some(TraceProtocol::Json));
    assert_eq!(
        TraceProtocol::parse(" protobuf "),
        Some(TraceProtocol::Protobuf)
    );
    assert_eq!(TraceProtocol::Json.content_type(), "application/json");
    assert_eq!(TraceProtocol::Json.as_str(), "json");
    assert_eq!(
        TraceProtocol::Protobuf.content_type(),
        "application/x-protobuf"
    );
    assert_eq!(TraceProtocol::Protobuf.as_str(), "protobuf");
    assert_eq!(
        TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "grpc")]))
            .unwrap()
            .protocol,
        TraceProtocol::Grpc
    );
    assert_eq!(TraceProtocol::parse(" grpc "), Some(TraceProtocol::Grpc));
    assert_eq!(TraceProtocol::Grpc.content_type(), "application/grpc");
    assert_eq!(TraceProtocol::Grpc.as_str(), "grpc");
    assert_eq!(TraceTail::parse("off"), Some(TraceTail::Off));
    assert_eq!(TraceTail::parse(" errors "), Some(TraceTail::Errors));
    assert_eq!(TraceTail::parse("OFF"), None);
    assert_eq!(TraceTail::Errors.as_str(), "errors");
    assert_eq!(TraceTail::Off.as_str(), "off");
    assert_eq!(
        TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "errors")]))
            .unwrap()
            .tail,
        TraceTail::Errors
    );

    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "101")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "abc")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SAMPLE_PERCENT", "-1")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SLOW_MS", "-1")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SLOW_MS", "")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_ENDPOINT", "ftp://example/x")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_SERVICE_NAME", "  ")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "grpcs")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "GRPC")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "JSON")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_PROTOCOL", "")])).is_err());
    assert_eq!(TraceProtocol::parse("JSON"), None);
    assert_eq!(TraceProtocol::parse("protobuf2"), None);
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "on")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "OFF")])).is_err());
    assert!(TraceConfig::parse(lookup(&[("NGINR_TRACE_TAIL", "")])).is_err());
    for (name, raw) in [
        ("NGINR_TRACE_BATCH_SPANS", ""),
        ("NGINR_TRACE_BATCH_SPANS", "abc"),
        ("NGINR_TRACE_BATCH_SPANS", "-1"),
        ("NGINR_TRACE_BATCH_SPANS", "64spans"),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", ""),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", "abc"),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", "-1"),
        ("NGINR_TRACE_BATCH_INTERVAL_MS", "1.5"),
    ] {
        assert!(
            TraceConfig::parse(lookup(&[(name, raw)])).is_err(),
            "{name}={raw:?} должен отклоняться"
        );
    }
    assert!(TraceEndpoint::parse("http://user:pass@example/v1/traces").is_err());
    assert!(TraceEndpoint::parse("http://example:99999/v1/traces").is_err());
    assert!(TraceEndpoint::parse("http://").is_err());
    assert!(TraceEndpoint::parse("http://example/space here").is_err());
    assert!(TraceEndpoint::parse("http://example/v1/traces#frag").is_err());
    assert!(TraceEndpoint::parse("http://::1:4318").is_err());
}

#[tokio::test]
async fn disabled_spans_are_noop_without_runtime() {
    assert!(
        !enabled(),
        "ожидается выключенная трассировка: не задавайте NGINR_TRACE_* в окружении тестов"
    );
    let mut root = start_root("http.request", 1);
    assert!(!root.is_recording());
    let context = root.context();
    assert_eq!(context.trace_id, [0; 16]);
    assert_eq!(context.span_id, [0; 8]);
    assert_eq!(context.parent_span_id, None);
    assert!(!context.is_valid());
    assert!(!context.is_recording());
    assert_eq!(context.trace_id_hex(), "0".repeat(32));
    assert_eq!(context.span_id_hex(), "0".repeat(16));
    assert!(context.traceparent().is_empty());
    root.set_str("key", "value");
    root.set_i64("number", 5);
    root.set_bool("flag", true);
    root.set_outcome("error");
    root.record_error("timeout");
    assert!(start_child("orphan", SpanKind::Internal)
        .context()
        .traceparent()
        .is_empty());
    let child = root.start_child("orphan.explicit", SpanKind::Client);
    assert!(!child.is_recording());
    child.finish();
    let explicit = start_child_with(&context, "orphan.free", SpanKind::Client);
    assert!(!explicit.is_recording());
    explicit.finish();
    let dropping = start_child("orphan.drop", SpanKind::Internal);
    drop(dropping);
    root.finish();

    // Нулевой контекст в in_context прозрачен: CURRENT не появляется.
    let seen = in_context(context.clone(), async { current().is_some() }).await;
    assert!(!seen);
    // Нулевой родитель для root равносилен отсутствию родителя: новый
    // trace_id и никакого parent_span_id (в реальном пути сюда попадает
    // только включённая трассировка; build_test_root обходит enabled()).
    let (no_parent, _capture) = build_test_root(
        "orphan.with.parent",
        2,
        Some(context.clone()),
        false,
        1_000,
        8,
    );
    let fresh = no_parent.context();
    assert!(fresh.is_valid());
    assert_eq!(fresh.parent_span_id, None);
    assert_ne!(fresh.trace_id, context.trace_id);
    drop(no_parent);
}

#[test]
fn span_and_context_are_send_types() {
    fn assert_send<T: Send>() {}
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send::<Span>();
    assert_send_sync::<TraceContext>();
    assert_send_sync::<TraceConfig>();
    assert_send_sync::<TraceStats>();
    assert_send_sync::<TraceBatch>();
    assert_send_sync::<SpanData>();
}

#[tokio::test]
async fn queue_offer_is_bounded_and_counts_drops() {
    let (tx, mut rx) = mpsc::channel::<TraceBatch>(2);
    let counters = Counters::default();
    let empty = || TraceBatch {
        spans: Vec::new(),
        dropped_spans: 0,
    };
    assert!(offer(&tx, &counters, empty()));
    assert!(offer(&tx, &counters, empty()));
    assert!(!offer(&tx, &counters, empty()));
    // Отказ не меняет текущую глубину и high-water.
    assert_eq!(counters.queued_traces.load(Ordering::Relaxed), 2);
    assert_eq!(counters.queued_spans.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queue_high_water.load(Ordering::Relaxed), 2);
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 2);
    assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 1);
    assert!(rx.try_recv().is_ok());
    assert!(offer(&tx, &counters, empty()));
    drop(rx);
    assert!(!offer(&tx, &counters, empty()));
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 3);
    assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 2);
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

async fn read_http_request<S>(stream: &mut S) -> (String, Vec<u8>)
where
    S: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt;
    let mut buf = Vec::new();
    let mut head_end: Option<usize> = None;
    let mut content_length = 0usize;
    loop {
        let mut chunk = [0u8; 4096];
        let read = stream.read(&mut chunk).await.unwrap();
        assert!(read > 0, "соединение закрыто до конца HTTP-запроса");
        buf.extend_from_slice(&chunk[..read]);
        if head_end.is_none() {
            if let Some(position) = find_subslice(&buf, b"\r\n\r\n") {
                let end = position + 4;
                head_end = Some(end);
                let head = String::from_utf8_lossy(&buf[..position]).to_ascii_lowercase();
                for line in head.split("\r\n") {
                    if let Some(value) = line.strip_prefix("content-length:") {
                        content_length = value.trim().parse().unwrap();
                    }
                }
            }
        }
        if let Some(end) = head_end {
            if buf.len() >= end + content_length {
                let head = String::from_utf8_lossy(&buf[..end]).to_string();
                return (head, buf[end..end + content_length].to_vec());
            }
        }
    }
}

async fn spawn_collector(status_line: &'static str) -> (SocketAddr, JoinHandle<(String, Vec<u8>)>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (head, body) = read_http_request(&mut stream).await;
        let response =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
        (head, body)
    });
    (address, task)
}

fn worker_config(address: SocketAddr, counters: &'static Counters) -> WorkerConfig {
    worker_config_with(address, counters, TraceProtocol::Json)
}

fn worker_config_with(
    address: SocketAddr,
    counters: &'static Counters,
    protocol: TraceProtocol,
) -> WorkerConfig {
    WorkerConfig {
        endpoint: Some(TraceEndpoint {
            https: false,
            host: "127.0.0.1".to_string(),
            port: address.port(),
            path: "/v1/traces".to_string(),
        }),
        timeout: Duration::from_secs(2),
        service_name: "svc-test".to_string(),
        protocol,
        batch_spans: 64,
        batch_interval: Duration::from_millis(100),
        export_retries: 0,
        export_backoff: Duration::from_millis(100),
        custom_ca: None,
        counters,
    }
}

fn buffering_worker_config(
    counters: &'static Counters,
    batch_spans: usize,
    batch_interval: Duration,
) -> WorkerConfig {
    WorkerConfig {
        endpoint: None,
        timeout: Duration::from_millis(50),
        service_name: "svc-test".to_string(),
        protocol: TraceProtocol::Json,
        batch_spans,
        batch_interval,
        export_retries: 0,
        export_backoff: Duration::from_millis(100),
        custom_ca: None,
        counters,
    }
}

fn single_sample_batch() -> TraceBatch {
    let (root, captured) = build_test_root("http.request", 9, None, true, 1_000, 8);
    root.finish();
    let mut batches = lock(&captured);
    batches.pop().unwrap()
}

fn batch_with_spans(count: usize) -> TraceBatch {
    let one = single_sample_batch();
    TraceBatch {
        spans: vec![one.spans[0].clone(); count],
        dropped_spans: 0,
    }
}

#[tokio::test]
async fn worker_posts_otlp_json_and_counts_export() {
    let (address, server) = spawn_collector("200 OK").await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(rx, worker_config(address, counters)),
    )
    .await
    .expect("worker не завершился по таймауту");
    let (head, body) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("сервер не ответил")
        .unwrap();
    assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "head: {head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: application/json"),
        "head: {head}"
    );
    assert!(lower.contains("content-length:"), "head: {head}");
    let value: Value = serde_json::from_slice(&body).unwrap();
    let spans = value["resourceSpans"][0]["scopeSpans"][0]["spans"]
        .as_array()
        .unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0]["name"], "http.request");
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_counts_failed_export_on_non_success() {
    let (address, server) = spawn_collector("503 Service Unavailable").await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(rx, worker_config(address, counters)),
    )
    .await
    .expect("worker не завершился по таймауту");
    let _ = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("сервер не ответил")
        .unwrap();
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
    // Неудачная попытка экспорта — всё равно завершённый сброс батча.
    assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches_shutdown.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batch_spans_total.load(Ordering::Relaxed), 1);
    assert_eq!(counters.max_batch_spans.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batch_spans_last.load(Ordering::Relaxed), 1);
    assert_eq!(counters.queued_traces.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_without_endpoint_buffers_internally() {
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    let config = WorkerConfig {
        endpoint: None,
        timeout: Duration::from_millis(50),
        service_name: "svc-test".to_string(),
        protocol: TraceProtocol::Json,
        batch_spans: 64,
        batch_interval: Duration::from_millis(100),
        export_retries: 0,
        export_backoff: Duration::from_millis(100),
        custom_ca: None,
        counters,
    };
    tokio::time::timeout(Duration::from_secs(5), run_worker(rx, config))
        .await
        .expect("worker не завершился по таймауту");
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
    let buffered = buffered_batches();
    assert!(!buffered.is_empty());
    assert_eq!(buffered.last().unwrap().spans[0].name, "http.request");
}

#[tokio::test]
async fn worker_uses_configured_batch_size_and_reports_batches() {
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    for _ in 0..5 {
        assert!(offer(&tx, counters, batch_with_spans(1)));
    }
    // Все пять пачек уже лежат в mpsc; worker ещё не запущен.
    assert_eq!(counters.queued_traces.load(Ordering::Relaxed), 5);
    assert_eq!(counters.queued_spans.load(Ordering::Relaxed), 5);
    assert_eq!(counters.queue_high_water.load(Ordering::Relaxed), 5);
    assert_eq!(counters.queued_spans_high_water.load(Ordering::Relaxed), 5);
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(
            rx,
            buffering_worker_config(counters, 2, Duration::from_secs(60)),
        ),
    )
    .await
    .expect("worker не завершился по таймауту");
    // batch_spans=2: [2, 2] по размеру, затем [1] при shutdown-дренаже.
    assert_eq!(counters.queued_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queued_spans.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queue_high_water.load(Ordering::Relaxed), 5);
    assert_eq!(counters.queued_spans_high_water.load(Ordering::Relaxed), 5);
    assert_eq!(counters.batches.load(Ordering::Relaxed), 3);
    assert_eq!(counters.batches_size.load(Ordering::Relaxed), 2);
    assert_eq!(counters.batches_interval.load(Ordering::Relaxed), 0);
    assert_eq!(counters.batches_shutdown.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batch_spans_total.load(Ordering::Relaxed), 5);
    assert_eq!(counters.max_batch_spans.load(Ordering::Relaxed), 2);
    assert_eq!(counters.batch_spans_last.load(Ordering::Relaxed), 1);
    // exported_traces считает TraceBatch (трейсы), а не flush-попытки: все 5
    // исходных пачек успешно попали во внутренний буфер.
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 5);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 5);
    assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_flushes_pending_on_configured_interval_while_queue_is_open() {
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    let worker = tokio::spawn(run_worker(
        rx,
        buffering_worker_config(counters, 64, Duration::from_millis(10)),
    ));
    let deadline = Instant::now() + Duration::from_secs(2);
    while counters.exported_traces.load(Ordering::Relaxed) == 0 {
        assert!(
            Instant::now() < deadline,
            "неполный батч не сбросился по настроенному интервалу"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(counters.queued_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queued_spans.load(Ordering::Relaxed), 0);
    assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches_interval.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches_size.load(Ordering::Relaxed), 0);
    assert_eq!(counters.batches_shutdown.load(Ordering::Relaxed), 0);
    assert_eq!(counters.batch_spans_last.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);

    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("worker не завершился по таймауту")
        .expect("worker завершился с ошибкой");
    // После interval-сброса pending пуст, shutdown-сброс не нужен.
    assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches_interval.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches_shutdown.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_honors_long_configured_interval() {
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    let worker = tokio::spawn(run_worker(
        rx,
        buffering_worker_config(counters, 64, Duration::from_secs(60)),
    ));
    // Старый фиксированный интервал (100 мс) уже сбросил бы батч; с
    // настроенными 60 с он обязан остаться в pending у worker-а.
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.batches.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queued_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.queued_spans.load(Ordering::Relaxed), 0);
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("worker не завершился по таймауту")
        .expect("worker завершился с ошибкой");
    assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches_interval.load(Ordering::Relaxed), 0);
    assert_eq!(counters.batches_shutdown.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn worker_posts_otlp_protobuf_with_content_type() {
    let (address, server) = spawn_collector("200 OK").await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(
            rx,
            worker_config_with(address, counters, TraceProtocol::Protobuf),
        ),
    )
    .await
    .expect("worker не завершился по таймауту");
    let (head, body) = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("сервер не ответил")
        .unwrap();
    assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "head: {head}");
    let lower = head.to_ascii_lowercase();
    assert!(
        lower.contains("content-type: application/x-protobuf"),
        "head: {head}"
    );
    assert!(lower.contains("content-length:"), "head: {head}");
    assert_eq!(body.first(), Some(&0x0a), "ожидался field 1 wire type 2");
    let request = pb_fields(&body);
    assert_eq!(request.len(), 1);
    assert_eq!(request[0].0, 1);
    let resource_spans = pb_bytes(&request, 1);
    assert_eq!(resource_spans.len(), 1);
    let decoded = pb_fields(resource_spans[0]);
    let scope_spans = pb_fields(pb_first_bytes(&decoded, 2));
    let spans = pb_bytes(&scope_spans, 2);
    assert_eq!(spans.len(), 1);
    let span = pb_fields(spans[0]);
    assert_eq!(pb_str(&span, 5), "http.request");
    assert_eq!(pb_varint(&span, 6), Some(2));
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
}

#[derive(Clone, Copy)]
enum GrpcMock {
    /// 200 + trailers `grpc-status: 0`.
    Ok,
    /// 200 + trailers с заданным (не нулевым) grpc-status.
    Status(&'static str),
    /// 200 + `grpc-status` в initial headers (trailers-only ответ).
    TrailersOnly,
    /// HTTP-статус без gRPC-успеха.
    HttpResponse(u16),
    /// 200 + END_STREAM без grpc-status.
    MissingStatus,
    /// Принять запрос и не отвечать (для проверки таймаута).
    Hang,
}

struct GrpcCapture {
    method: String,
    path: String,
    content_type: Option<String>,
    te: Option<String>,
    grpc_encoding: Option<String>,
    body: Vec<u8>,
    alpn: Option<String>,
}

/// Локальный h2-мок OTLP/gRPC коллектора: принимает один поток, читает
/// тело (gRPC-фрейм) и отвечает согласно режиму. Соединение драйвится
/// циклом `accept`, поэтому тело читается в отдельной задаче.
async fn serve_grpc_connection<S>(socket: S, mode: GrpcMock) -> GrpcCapture
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut connection = h2::server::handshake(socket).await.unwrap();
    let (capture_tx, capture_rx) = tokio::sync::oneshot::channel();
    let mut capture_tx = Some(capture_tx);
    let mut first = true;
    while let Some(next) = connection.accept().await {
        let Ok((request, mut respond)) = next else {
            break;
        };
        if !first {
            respond.send_reset(h2::Reason::CANCEL);
            continue;
        }
        first = false;
        let capture_tx = capture_tx.take().expect("один запрос в моке");
        tokio::spawn(async move {
            let (parts, mut body) = request.into_parts();
            let mut bytes = Vec::new();
            while let Some(chunk) = body.data().await {
                let Ok(chunk) = chunk else { break };
                bytes.extend_from_slice(&chunk);
                let _ = body.flow_control().release_capacity(chunk.len());
            }
            let capture = GrpcCapture {
                method: parts.method.to_string(),
                path: parts.uri.path().to_string(),
                content_type: parts
                    .headers
                    .get("content-type")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
                te: parts
                    .headers
                    .get("te")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
                grpc_encoding: parts
                    .headers
                    .get("grpc-encoding")
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_string),
                body: bytes,
                alpn: None,
            };
            if let GrpcMock::Hang = mode {
                tokio::time::sleep(Duration::from_secs(30)).await;
                return;
            }
            match mode {
                GrpcMock::Ok | GrpcMock::Status(_) => {
                    let response = hyper::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    let mut send = respond.send_response(response, false).unwrap();
                    let code = match mode {
                        GrpcMock::Ok => "0",
                        GrpcMock::Status(code) => code,
                        _ => unreachable!(),
                    };
                    let mut trailers = hyper::HeaderMap::new();
                    trailers.insert("grpc-status", code.parse().unwrap());
                    send.send_trailers(trailers).unwrap();
                }
                GrpcMock::TrailersOnly => {
                    let response = hyper::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .header("grpc-status", "0")
                        .body(())
                        .unwrap();
                    respond.send_response(response, true).unwrap();
                }
                GrpcMock::MissingStatus => {
                    let response = hyper::Response::builder()
                        .status(200)
                        .header("content-type", "application/grpc")
                        .body(())
                        .unwrap();
                    respond.send_response(response, true).unwrap();
                }
                GrpcMock::HttpResponse(status) => {
                    let response = hyper::Response::builder().status(status).body(()).unwrap();
                    respond.send_response(response, true).unwrap();
                }
                GrpcMock::Hang => unreachable!(),
            }
            let _ = capture_tx.send(capture);
        });
    }
    capture_rx
        .await
        .unwrap_or_else(|_| panic!("gRPC-мок не получил запрос"))
}

async fn spawn_grpc_collector(mode: GrpcMock) -> (SocketAddr, JoinHandle<GrpcCapture>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let task = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        serve_grpc_connection(socket, mode).await
    });
    (address, task)
}

#[tokio::test]
async fn worker_grpc_exports_protobuf_over_h2() {
    let (address, server) = spawn_grpc_collector(GrpcMock::Ok).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(
            rx,
            worker_config_with(address, counters, TraceProtocol::Grpc),
        ),
    )
    .await
    .expect("worker не завершился по таймауту");
    let capture = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("gRPC-сервер не ответил")
        .unwrap();
    assert_eq!(capture.method, "POST");
    assert_eq!(
        capture.path,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
    );
    assert_eq!(capture.content_type.as_deref(), Some("application/grpc"));
    assert_eq!(capture.te.as_deref(), Some("trailers"));
    assert_eq!(capture.grpc_encoding.as_deref(), Some("identity"));
    // gRPC framing: compressed=0, big-endian u32 length, protobuf payload.
    assert_eq!(capture.body[0], 0);
    let len = u32::from_be_bytes(capture.body[1..5].try_into().unwrap()) as usize;
    assert_eq!(len, capture.body.len() - 5);
    let request = pb_fields(&capture.body[5..]);
    assert_eq!(request.len(), 1);
    let resource_spans = pb_bytes(&request, 1);
    assert_eq!(resource_spans.len(), 1);
    let rs = pb_fields(resource_spans[0]);
    let resource = pb_fields(pb_first_bytes(&rs, 1));
    assert_eq!(
        pb_attrs(&resource, 1),
        vec![(
            "service.name".to_string(),
            PBValue::Str("svc-test".to_string())
        )]
    );
    let scope_spans = pb_fields(pb_first_bytes(&rs, 2));
    let spans = pb_bytes(&scope_spans, 2);
    assert_eq!(spans.len(), 1);
    let span = pb_fields(spans[0]);
    assert_eq!(pb_str(&span, 5), "http.request");
    assert_eq!(pb_varint(&span, 6), Some(2));
    let status = pb_fields(pb_first_bytes(&span, 15));
    assert_eq!(pb_varint(&status, 3), Some(1));
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_grpc_accepts_trailers_only_grpc_status() {
    let (address, server) = spawn_grpc_collector(GrpcMock::TrailersOnly).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(
            rx,
            worker_config_with(address, counters, TraceProtocol::Grpc),
        ),
    )
    .await
    .expect("worker не завершился по таймауту");
    let capture = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("gRPC-сервер не ответил")
        .unwrap();
    assert_eq!(capture.content_type.as_deref(), Some("application/grpc"));
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_grpc_failures_count_failed_exports() {
    for mode in [
        GrpcMock::Status("13"),
        GrpcMock::HttpResponse(500),
        GrpcMock::HttpResponse(204),
        GrpcMock::MissingStatus,
    ] {
        let (address, server) = spawn_grpc_collector(mode).await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let (tx, rx) = mpsc::channel::<TraceBatch>(8);
        assert!(offer(&tx, counters, single_sample_batch()));
        drop(tx);
        tokio::time::timeout(
            Duration::from_secs(5),
            run_worker(
                rx,
                worker_config_with(address, counters, TraceProtocol::Grpc),
            ),
        )
        .await
        .expect("worker не завершился по таймауту");
        let capture = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("gRPC-сервер не ответил")
            .unwrap();
        assert!(!capture.body.is_empty());
        assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
        assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn worker_grpc_timeout_counts_failed_export() {
    let (address, server) = spawn_grpc_collector(GrpcMock::Hang).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    let mut config = worker_config_with(address, counters, TraceProtocol::Grpc);
    config.timeout = Duration::from_millis(120);
    let started = Instant::now();
    tokio::time::timeout(Duration::from_secs(5), run_worker(rx, config))
        .await
        .expect("worker не завершился по таймауту");
    assert!(
        started.elapsed() < Duration::from_secs(4),
        "таймаут RPC не сработал"
    );
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
    server.abort();
}

// ---------- TRACE-EXPORT-01: пользовательский CA и ограниченные повторы ----------

fn trace_config_from_env(pairs: &[(&str, &str)]) -> Result<TraceConfig, String> {
    let pairs: Vec<(String, String)> = pairs
        .iter()
        .map(|(key, value)| ((*key).to_string(), (*value).to_string()))
        .collect();
    TraceConfig::parse(|name| {
        Ok(pairs
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.clone()))
    })
}

#[test]
fn config_parses_and_clamps_retry_env() {
    let cfg = TraceConfig::parse(|_| Ok(None)).unwrap();
    assert_eq!(cfg.export_retries, 0);
    assert_eq!(cfg.export_backoff, Duration::from_millis(100));
    assert_eq!(cfg.ca_certificate, None);
    assert!(cfg.custom_ca.is_none());

    let cfg = trace_config_from_env(&[
        ("NGINR_TRACE_EXPORT_RETRIES", "3"),
        ("NGINR_TRACE_EXPORT_BACKOFF_MS", "250"),
    ])
    .unwrap();
    assert_eq!(cfg.export_retries, 3);
    assert_eq!(cfg.export_backoff, Duration::from_millis(250));

    let cfg = trace_config_from_env(&[
        ("NGINR_TRACE_EXPORT_RETRIES", "999999"),
        ("NGINR_TRACE_EXPORT_BACKOFF_MS", "999999999"),
    ])
    .unwrap();
    assert_eq!(cfg.export_retries, 10);
    assert_eq!(cfg.export_backoff, Duration::from_millis(60_000));

    let cfg = trace_config_from_env(&[("NGINR_TRACE_EXPORT_BACKOFF_MS", "0")]).unwrap();
    assert_eq!(cfg.export_backoff, Duration::from_millis(1));
    let cfg = trace_config_from_env(&[("NGINR_TRACE_EXPORT_RETRIES", "0")]).unwrap();
    assert_eq!(cfg.export_retries, 0);

    for (name, raw) in [
        ("NGINR_TRACE_EXPORT_RETRIES", ""),
        ("NGINR_TRACE_EXPORT_RETRIES", "abc"),
        ("NGINR_TRACE_EXPORT_RETRIES", "-1"),
        ("NGINR_TRACE_EXPORT_RETRIES", "1.5"),
        ("NGINR_TRACE_EXPORT_BACKOFF_MS", ""),
        ("NGINR_TRACE_EXPORT_BACKOFF_MS", "abc"),
        ("NGINR_TRACE_EXPORT_BACKOFF_MS", "-1"),
        ("NGINR_TRACE_EXPORT_BACKOFF_MS", "1.5"),
    ] {
        assert!(
            trace_config_from_env(&[(name, raw)]).is_err(),
            "{name}={raw:?} должен отклоняться"
        );
    }
}

#[test]
fn retry_delay_is_exponential_and_capped() {
    let base = Duration::from_millis(100);
    assert_eq!(
        super::export::retry_delay(base, 0),
        Duration::from_millis(100)
    );
    assert_eq!(
        super::export::retry_delay(base, 1),
        Duration::from_millis(200)
    );
    assert_eq!(
        super::export::retry_delay(base, 2),
        Duration::from_millis(400)
    );
    assert_eq!(
        super::export::retry_delay(Duration::from_millis(10_000), 4),
        Duration::from_millis(60_000)
    );
    assert_eq!(
        super::export::retry_delay(Duration::from_secs(60), 10),
        Duration::from_millis(60_000)
    );
}

#[derive(Clone)]
struct TestPki {
    ca_pem: String,
    cert_pem: String,
    key_pem: String,
}

impl TestPki {
    fn new(name: &str) -> Self {
        let mut ca_params =
            rcgen::CertificateParams::new(vec!["trace-test-ca".to_string()]).unwrap();
        ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca_params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let key = rcgen::KeyPair::generate().unwrap();
        let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
        params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::DigitalSignature,
            rcgen::KeyUsagePurpose::KeyEncipherment,
        ];
        let issuer = rcgen::Issuer::from_params(&ca_params, &ca_key);
        let cert = params.signed_by(&key, &issuer).unwrap();
        Self {
            ca_pem: ca_cert.pem(),
            cert_pem: cert.pem(),
            key_pem: key.serialize_pem(),
        }
    }
}

#[test]
fn config_validates_ca_certificate_and_disables_invalid_file() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("localhost");
    let good = dir.path().join("ca.pem");
    std::fs::write(&good, &pki.ca_pem).unwrap();
    let cfg =
        trace_config_from_env(&[("NGINR_TRACE_CA_CERTIFICATE", good.to_str().unwrap())]).unwrap();
    assert_eq!(cfg.ca_certificate.as_deref(), Some(good.as_path()));
    assert!(cfg.custom_ca.is_some());

    let missing = dir.path().join("missing.pem");
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let garbage = dir.path().join("garbage.pem");
    std::fs::write(&garbage, "not a certificate\n").unwrap();
    let oversized = dir.path().join("oversized.pem");
    std::fs::write(&oversized, vec![b'x'; 1024 * 1024 + 1]).unwrap();
    for path in [&missing, &empty, &garbage, &oversized] {
        assert!(
            trace_config_from_env(&[("NGINR_TRACE_CA_CERTIFICATE", path.to_str().unwrap())])
                .is_err(),
            "некорректный CA {} должен давать ошибку конфигурации",
            path.display()
        );
    }
    assert!(
        trace_config_from_env(&[("NGINR_TRACE_CA_CERTIFICATE", "")]).is_err(),
        "пустой путь CA должен отклоняться"
    );
    assert!(
        trace_config_from_env(&[("NGINR_TRACE_CA_CERTIFICATE", dir.path().to_str().unwrap())])
            .is_err(),
        "каталог вместо PEM-файла должен отклоняться"
    );
}

fn load_trace_ca(path: &std::path::Path) -> super::config::TraceCa {
    trace_config_from_env(&[("NGINR_TRACE_CA_CERTIFICATE", path.to_str().unwrap())])
        .unwrap()
        .custom_ca
        .expect("CA должен быть загружен")
}

#[derive(Clone, Copy)]
enum HttpMock {
    Status(&'static str),
    Hang,
}

/// Локальный HTTP-мок: на каждое принятое TCP-соединение отвечает по
/// сценарию. Каждая попытка `post_otlp` открывает новое соединение.
async fn spawn_http_script(
    replies: Vec<HttpMock>,
) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);
    let task = tokio::spawn(async move {
        for reply in replies {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = read_http_request(&mut stream).await;
                match reply {
                    HttpMock::Status(status_line) => {
                        let response = format!(
                            "HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                        );
                        let _ = stream.write_all(response.as_bytes()).await;
                        let _ = stream.flush().await;
                    }
                    HttpMock::Hang => {
                        tokio::time::sleep(Duration::from_secs(5)).await;
                    }
                }
            });
        }
    });
    (address, attempts, task)
}

async fn spawn_grpc_script(modes: Vec<GrpcMock>) -> (SocketAddr, Arc<AtomicUsize>, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let attempts = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&attempts);
    let task = tokio::spawn(async move {
        for mode in modes {
            let Ok((socket, _)) = listener.accept().await else {
                break;
            };
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let _ = serve_grpc_connection(socket, mode).await;
            });
        }
    });
    (address, attempts, task)
}

async fn run_one_batch_worker(config: WorkerConfig) {
    let counters = config.counters;
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), run_worker(rx, config))
        .await
        .expect("worker не завершился по таймауту");
}

fn retry_worker_config(
    address: SocketAddr,
    counters: &'static Counters,
    protocol: TraceProtocol,
    retries: u32,
    backoff: Duration,
) -> WorkerConfig {
    let mut config = worker_config_with(address, counters, protocol);
    config.export_retries = retries;
    config.export_backoff = backoff;
    config
}

#[tokio::test]
async fn worker_http_retries_503_and_429_until_success() {
    for protocol in [TraceProtocol::Json, TraceProtocol::Protobuf] {
        let (address, attempts, server) = spawn_http_script(vec![
            HttpMock::Status("503 Service Unavailable"),
            HttpMock::Status("429 Too Many Requests"),
            HttpMock::Status("200 OK"),
        ])
        .await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(retry_worker_config(
            address,
            counters,
            protocol,
            2,
            Duration::from_millis(2),
        ))
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "{protocol:?}");
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 2);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
        assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
        server.abort();
    }
}

#[tokio::test]
async fn worker_http_retry_exhaustion_counts_failed_once() {
    for protocol in [TraceProtocol::Json, TraceProtocol::Protobuf] {
        let (address, attempts, server) = spawn_http_script(vec![
            HttpMock::Status("500 Internal Server Error"),
            HttpMock::Status("503 Service Unavailable"),
            HttpMock::Status("500 Internal Server Error"),
        ])
        .await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(retry_worker_config(
            address,
            counters,
            protocol,
            2,
            Duration::from_millis(2),
        ))
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 3, "{protocol:?}");
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 2);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 1);
        assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
        server.abort();
    }
}

#[tokio::test]
async fn worker_http_4xx_is_not_retried() {
    for protocol in [TraceProtocol::Json, TraceProtocol::Protobuf] {
        let (address, attempts, server) = spawn_http_script(vec![
            HttpMock::Status("400 Bad Request"),
            HttpMock::Status("200 OK"),
        ])
        .await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(retry_worker_config(
            address,
            counters,
            protocol,
            3,
            Duration::from_millis(1),
        ))
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "{protocol:?}");
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
        server.abort();
    }
}

#[tokio::test]
async fn worker_http_timeout_is_retried() {
    for protocol in [TraceProtocol::Json, TraceProtocol::Protobuf] {
        let (address, attempts, server) =
            spawn_http_script(vec![HttpMock::Hang, HttpMock::Status("200 OK")]).await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let mut config =
            retry_worker_config(address, counters, protocol, 1, Duration::from_millis(2));
        config.timeout = Duration::from_millis(100);
        let started = Instant::now();
        run_one_batch_worker(config).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 2, "{protocol:?}");
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 1);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
        server.abort();
    }
}

#[tokio::test]
async fn worker_default_retries_zero_makes_single_attempt() {
    for protocol in [TraceProtocol::Json, TraceProtocol::Protobuf] {
        let (address, attempts, server) = spawn_http_script(vec![
            HttpMock::Status("503 Service Unavailable"),
            HttpMock::Status("200 OK"),
        ])
        .await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        let config = worker_config_with(address, counters, protocol);
        assert_eq!(config.export_retries, 0);
        run_one_batch_worker(config).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1, "{protocol:?}");
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
        server.abort();
    }
}

#[tokio::test]
async fn retry_backoff_does_not_block_queue_offers() {
    let (address, attempts, server) = spawn_http_script(vec![
        HttpMock::Hang,
        HttpMock::Status("200 OK"),
        HttpMock::Status("200 OK"),
    ])
    .await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(1);
    let mut config = worker_config(address, counters);
    config.timeout = Duration::from_millis(400);
    config.batch_interval = Duration::from_millis(10);
    config.export_retries = 1;
    config.export_backoff = Duration::from_millis(20);
    let worker = tokio::spawn(run_worker(rx, config));
    assert!(offer(&tx, counters, single_sample_batch()));
    let deadline = Instant::now() + Duration::from_secs(2);
    while attempts.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "worker не начал первую попытку экспорта"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Worker ждёт таймаута первой попытки; очередь (ёмкость 1) не блокирует
    // вызывающего: второй батч помещается, третий сразу отбрасывается.
    let started = Instant::now();
    assert!(offer(&tx, counters, single_sample_batch()));
    assert!(!offer(&tx, counters, single_sample_batch()));
    assert!(
        started.elapsed() < Duration::from_millis(100),
        "offer заблокировался на повторе: {:?}",
        started.elapsed()
    );
    drop(tx);
    tokio::time::timeout(Duration::from_secs(5), worker)
        .await
        .expect("worker не завершился по таймауту")
        .expect("worker завершился с ошибкой");
    assert_eq!(counters.enqueued_traces.load(Ordering::Relaxed), 2);
    assert_eq!(counters.dropped_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 2);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 1);
    server.abort();
}

#[tokio::test]
async fn worker_grpc_retries_unavailable_and_deadline_exceeded() {
    let (address, attempts, server) = spawn_grpc_script(vec![
        GrpcMock::Status("14"),
        GrpcMock::Status("4"),
        GrpcMock::Ok,
    ])
    .await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    run_one_batch_worker(retry_worker_config(
        address,
        counters,
        TraceProtocol::Grpc,
        2,
        Duration::from_millis(2),
    ))
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 2);
    assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
    server.abort();
}

#[tokio::test]
async fn worker_grpc_retry_exhaustion_counts_failed_once() {
    let (address, attempts, server) = spawn_grpc_script(vec![
        GrpcMock::Status("14"),
        GrpcMock::Status("4"),
        GrpcMock::Status("14"),
    ])
    .await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    run_one_batch_worker(retry_worker_config(
        address,
        counters,
        TraceProtocol::Grpc,
        2,
        Duration::from_millis(2),
    ))
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 2);
    assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 1);
    assert_eq!(counters.batches.load(Ordering::Relaxed), 1);
    server.abort();
}

#[tokio::test]
async fn worker_grpc_does_not_retry_permanent_statuses() {
    for mode in [
        GrpcMock::Status("3"),
        GrpcMock::Status("13"),
        GrpcMock::HttpResponse(400),
        GrpcMock::MissingStatus,
    ] {
        let (address, attempts, server) = spawn_grpc_script(vec![mode, GrpcMock::Ok]).await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(retry_worker_config(
            address,
            counters,
            TraceProtocol::Grpc,
            3,
            Duration::from_millis(1),
        ))
        .await;
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
        server.abort();
    }
}

#[tokio::test]
async fn worker_grpc_timeout_is_retried() {
    let (address, attempts, server) = spawn_grpc_script(vec![GrpcMock::Hang, GrpcMock::Ok]).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let mut config = retry_worker_config(
        address,
        counters,
        TraceProtocol::Grpc,
        1,
        Duration::from_millis(2),
    );
    config.timeout = Duration::from_millis(100);
    let started = Instant::now();
    run_one_batch_worker(config).await;
    assert_eq!(attempts.load(Ordering::SeqCst), 2);
    assert!(started.elapsed() < Duration::from_secs(2));
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 1);
    assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
    server.abort();
}

#[tokio::test]
async fn worker_grpc_default_retries_zero_makes_single_attempt() {
    let (address, attempts, server) =
        spawn_grpc_script(vec![GrpcMock::Status("14"), GrpcMock::Ok]).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let config = worker_config_with(address, counters, TraceProtocol::Grpc);
    assert_eq!(config.export_retries, 0);
    run_one_batch_worker(config).await;
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
    server.abort();
}

#[tokio::test]
async fn worker_cancellation_during_retry_backoff_is_prompt() {
    let (address, attempts, server) = spawn_http_script(vec![
        HttpMock::Status("503 Service Unavailable"),
        HttpMock::Status("200 OK"),
    ])
    .await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    let mut config = retry_worker_config(
        address,
        counters,
        TraceProtocol::Json,
        10,
        Duration::from_millis(60_000),
    );
    config.timeout = Duration::from_secs(2);
    let worker = tokio::spawn(run_worker(rx, config));
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    let deadline = Instant::now() + Duration::from_secs(2);
    while attempts.load(Ordering::SeqCst) == 0 {
        assert!(
            Instant::now() < deadline,
            "worker не начал первую попытку экспорта"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    tokio::time::sleep(Duration::from_millis(80)).await;
    // Worker уже получил 503 и спит в backoff; повтор ещё не начался.
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
    let started = Instant::now();
    worker.abort();
    let joined = tokio::time::timeout(Duration::from_millis(500), worker)
        .await
        .expect("abort не завершил worker вовремя")
        .expect_err("worker должен быть отменён");
    assert!(joined.is_cancelled());
    assert!(started.elapsed() < Duration::from_millis(500));
    assert_eq!(
        attempts.load(Ordering::SeqCst),
        1,
        "после отмены worker не должен начинать повтор"
    );
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
    server.abort();
}

fn tls_server_config(pki: &TestPki, alpn: &[&str]) -> Arc<rustls::ServerConfig> {
    use rustls::pki_types::pem::PemObject;
    let certs = rustls::pki_types::CertificateDer::pem_slice_iter(pki.cert_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::from_pem_slice(pki.key_pem.as_bytes()).unwrap();
    let mut config = rustls::ServerConfig::builder_with_provider(crate::tls::ring_provider())
        .with_protocol_versions(&[&rustls::version::TLS12, &rustls::version::TLS13])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(certs, key)
        .unwrap();
    config.alpn_protocols = alpn.iter().map(|item| item.as_bytes().to_vec()).collect();
    Arc::new(config)
}

/// `localhost` на части Windows-хостов сначала даёт `::1`. Коллектор слушает
/// оба loopback-адреса на одном порту, иначе клиент не доходит до accept.
async fn bind_loopback_pair() -> (
    SocketAddr,
    tokio::net::TcpListener,
    Option<tokio::net::TcpListener>,
) {
    let v4 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = v4.local_addr().unwrap();
    let v6 = tokio::net::TcpListener::bind((std::net::Ipv6Addr::LOCALHOST, address.port()))
        .await
        .ok();
    (address, v4, v6)
}

async fn accept_loopback(
    v4: &tokio::net::TcpListener,
    v6: Option<&tokio::net::TcpListener>,
) -> Option<tokio::net::TcpStream> {
    match v6 {
        Some(v6) => tokio::select! {
            accepted = v4.accept() => accepted.ok().map(|(tcp, _)| tcp),
            accepted = v6.accept() => accepted.ok().map(|(tcp, _)| tcp),
        },
        None => v4.accept().await.ok().map(|(tcp, _)| tcp),
    }
}

async fn spawn_tls_http_collector(
    pki: TestPki,
    status_line: &'static str,
) -> (SocketAddr, JoinHandle<Option<(String, Vec<u8>)>>) {
    use tokio::io::AsyncWriteExt;
    let (address, v4, v6) = bind_loopback_pair().await;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_server_config(&pki, &[]));
    let task = tokio::spawn(async move {
        let tcp = accept_loopback(&v4, v6.as_ref()).await?;
        let mut stream = acceptor.accept(tcp).await.ok()?;
        let (head, body) = read_http_request(&mut stream).await;
        let response =
            format!("HTTP/1.1 {status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(response.as_bytes()).await.ok()?;
        stream.flush().await.ok()?;
        Some((head, body))
    });
    (address, task)
}

async fn spawn_tls_grpc_collector(
    pki: TestPki,
    mode: GrpcMock,
) -> (SocketAddr, JoinHandle<Option<GrpcCapture>>) {
    let (address, v4, v6) = bind_loopback_pair().await;
    let acceptor = tokio_rustls::TlsAcceptor::from(tls_server_config(&pki, &["h2"]));
    let task = tokio::spawn(async move {
        let tcp = accept_loopback(&v4, v6.as_ref()).await?;
        let stream = acceptor.accept(tcp).await.ok()?;
        let alpn = stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned());
        let mut capture = serve_grpc_connection(stream, mode).await;
        capture.alpn = alpn;
        Some(capture)
    });
    (address, task)
}

fn worker_config_tls(
    address: SocketAddr,
    host: &str,
    counters: &'static Counters,
    protocol: TraceProtocol,
    custom_ca: Option<super::config::TraceCa>,
) -> WorkerConfig {
    let mut config = worker_config_with(address, counters, protocol);
    config.endpoint = Some(TraceEndpoint {
        https: true,
        host: host.to_string(),
        port: address.port(),
        path: "/v1/traces".to_string(),
    });
    config.custom_ca = custom_ca;
    config
}

#[tokio::test]
async fn tls_custom_ca_allows_http_json_and_protobuf() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("localhost");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    let wrong_pki = TestPki::new("localhost");
    let wrong_path = dir.path().join("wrong-ca.pem");
    std::fs::write(&wrong_path, &wrong_pki.ca_pem).unwrap();

    for protocol in [TraceProtocol::Json, TraceProtocol::Protobuf] {
        // Без пользовательского CA самоподписанный локальный CA не доверен.
        let (address, server) = spawn_tls_http_collector(pki.clone(), "200 OK").await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(worker_config_tls(
            address,
            "localhost",
            counters,
            protocol,
            None,
        ))
        .await;
        let capture = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("TLS-сервер не завершился")
            .unwrap();
        assert!(
            capture.is_none(),
            "{protocol:?}: без CA TLS не должен установиться"
        );
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);

        // Чужой CA не подходит.
        let (address, server) = spawn_tls_http_collector(pki.clone(), "200 OK").await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(worker_config_tls(
            address,
            "localhost",
            counters,
            protocol,
            Some(load_trace_ca(&wrong_path)),
        ))
        .await;
        let capture = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("TLS-сервер не завершился")
            .unwrap();
        assert!(
            capture.is_none(),
            "{protocol:?}: чужой CA не должен доверяться"
        );
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);

        // Свой CA из NGINR_TRACE_CA_CERTIFICATE разрешает HTTPS.
        let (address, server) = spawn_tls_http_collector(pki.clone(), "200 OK").await;
        let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
        run_one_batch_worker(worker_config_tls(
            address,
            "localhost",
            counters,
            protocol,
            Some(load_trace_ca(&ca_path)),
        ))
        .await;
        let (head, body) = tokio::time::timeout(Duration::from_secs(5), server)
            .await
            .expect("TLS-сервер не ответил")
            .unwrap()
            .expect("с пользовательским CA TLS должен установиться");
        assert!(head.starts_with("POST /v1/traces HTTP/1.1"), "{head}");
        assert!(
            head.to_ascii_lowercase()
                .contains(&format!("content-type: {}", protocol.content_type())),
            "{protocol:?}: {head}"
        );
        assert!(!body.is_empty());
        assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
        assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
        assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
        assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
    }
}

#[tokio::test]
async fn tls_custom_ca_allows_grpc_over_h2() {
    let dir = tempfile::tempdir().unwrap();
    let pki = TestPki::new("localhost");
    let ca_path = dir.path().join("ca.pem");
    std::fs::write(&ca_path, &pki.ca_pem).unwrap();
    let wrong_pki = TestPki::new("localhost");
    let wrong_path = dir.path().join("wrong-ca.pem");
    std::fs::write(&wrong_path, &wrong_pki.ca_pem).unwrap();

    // Без CA gRPC TLS терпит неудачу.
    let (address, server) = spawn_tls_grpc_collector(pki.clone(), GrpcMock::Ok).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    run_one_batch_worker(worker_config_tls(
        address,
        "localhost",
        counters,
        TraceProtocol::Grpc,
        None,
    ))
    .await;
    let capture = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("TLS gRPC-сервер не завершился")
        .unwrap();
    assert!(capture.is_none(), "без CA gRPC TLS не должен установиться");
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);

    // Чужой CA не подходит.
    let (address, server) = spawn_tls_grpc_collector(pki.clone(), GrpcMock::Ok).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    run_one_batch_worker(worker_config_tls(
        address,
        "localhost",
        counters,
        TraceProtocol::Grpc,
        Some(load_trace_ca(&wrong_path)),
    ))
    .await;
    let capture = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("TLS gRPC-сервер не завершился")
        .unwrap();
    assert!(
        capture.is_none(),
        "чужой CA не должен доверяться в gRPC TLS"
    );
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 0);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 1);

    // Свой CA разрешает gRPC TLS; согласованный ALPN — h2.
    let (address, server) = spawn_tls_grpc_collector(pki.clone(), GrpcMock::Ok).await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    run_one_batch_worker(worker_config_tls(
        address,
        "localhost",
        counters,
        TraceProtocol::Grpc,
        Some(load_trace_ca(&ca_path)),
    ))
    .await;
    let capture = tokio::time::timeout(Duration::from_secs(5), server)
        .await
        .expect("TLS gRPC-сервер не ответил")
        .unwrap()
        .expect("с пользовательским CA gRPC TLS должен установиться");
    assert_eq!(capture.alpn.as_deref(), Some("h2"));
    assert_eq!(capture.method, "POST");
    assert_eq!(
        capture.path,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export"
    );
    assert_eq!(capture.content_type.as_deref(), Some("application/grpc"));
    assert!(!capture.body.is_empty());
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.exported_spans.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
}

#[tokio::test]
async fn worker_grpc_retries_http_503_and_429() {
    let (address, attempts, server) = spawn_grpc_script(vec![
        GrpcMock::HttpResponse(503),
        GrpcMock::HttpResponse(429),
        GrpcMock::Ok,
    ])
    .await;
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    run_one_batch_worker(retry_worker_config(
        address,
        counters,
        TraceProtocol::Grpc,
        2,
        Duration::from_millis(2),
    ))
    .await;
    assert_eq!(attempts.load(Ordering::SeqCst), 3);
    assert_eq!(counters.exported_traces.load(Ordering::Relaxed), 1);
    assert_eq!(counters.failed_exports.load(Ordering::Relaxed), 0);
    assert_eq!(counters.export_retries.load(Ordering::Relaxed), 2);
    assert_eq!(counters.export_retry_exhausted.load(Ordering::Relaxed), 0);
    server.abort();
}

// ---------- TRACE-PROP-01: baggage decoding и vendor merge tracestate ----------

#[test]
fn baggage_decodes_w3c_examples_and_percent_octets() {
    // Примеры из W3C Baggage (включая UTF-8, закодированный в value).
    let header = "userId=Am%C3%A9lie,serverNode=DF%2028,isProduction=false";
    let entries: Vec<BaggageEntry> = baggage_iter(header).unwrap().collect();
    assert_eq!(
        entries,
        vec![
            BaggageEntry {
                key: "userId".into(),
                value: "Amélie".into(),
            },
            BaggageEntry {
                key: "serverNode".into(),
                value: "DF 28".into(),
            },
            BaggageEntry {
                key: "isProduction".into(),
                value: "false".into(),
            },
        ]
    );
    assert_eq!(baggage_value(header, "userId").as_deref(), Some("Amélie"));
    assert_eq!(
        baggage_value(header, "serverNode").as_deref(),
        Some("DF 28")
    );
    assert_eq!(baggage_value(header, "missing"), None);

    // W3C: value MAY содержать '='; percent-encoding декодируется только в
    // значении; '+' — литеральный плюс, а не пробел.
    let header = "a=hello%20world%2Cnext%3Btail%3Dend,b=1+1,c=%2B,d=100%25,e=a=b=c";
    let state = RemoteState::new(None, Some(header));
    assert_eq!(state.baggage(), Some(header));
    let entries: Vec<(String, String)> = state
        .baggage_iter()
        .map(|entry| (entry.key, entry.value))
        .collect();
    assert_eq!(
        entries,
        vec![
            ("a".into(), "hello world,next;tail=end".into()),
            ("b".into(), "1+1".into()),
            ("c".into(), "+".into()),
            ("d".into(), "100%".into()),
            ("e".into(), "a=b=c".into()),
        ]
    );
    assert_eq!(
        state.baggage_value("a").as_deref(),
        Some("hello world,next;tail=end")
    );
    assert_eq!(state.baggage_value("b").as_deref(), Some("1+1"));
    // Нижний регистр hex и невалидные UTF-8 октеты (W3C требует U+FFFD).
    assert_eq!(
        decode_baggage_value("x%2fy%ffz").as_deref(),
        Some("x/y\u{FFFD}z")
    );
    assert_eq!(
        baggage_value("x=low%2fhigh", "x").as_deref(),
        Some("low/high")
    );
    // OWS вокруг разделителей не попадает в ключ/значение; properties
    // сохраняются в нормализованной строке для дальнейшей передачи.
    let state = RemoteState::new(
        None,
        Some("  key1 = value1 ; property1 ; property2 , key2 = value2  "),
    );
    assert_eq!(
        state.baggage(),
        Some("key1=value1;property1;property2,key2=value2")
    );
    assert_eq!(state.baggage_value("key1").as_deref(), Some("value1"));
    assert_eq!(state.baggage_value("key2").as_deref(), Some("value2"));
}

#[test]
fn baggage_duplicates_keep_order_and_single_lookup_takes_first() {
    let header = "a=first,a=second,b=plain;prop=1,a=third";
    let state = RemoteState::new(None, Some(header));
    // W3C не гарантирует уникальность: исходный порядок и все дубликаты
    // сохраняются как в строке распространения, так и в итераторе.
    assert_eq!(state.baggage(), Some(header));
    let entries: Vec<(String, String)> = state
        .baggage_iter()
        .map(|entry| (entry.key, entry.value))
        .collect();
    assert_eq!(
        entries,
        vec![
            ("a".into(), "first".into()),
            ("a".into(), "second".into()),
            ("b".into(), "plain".into()),
            ("a".into(), "third".into()),
        ]
    );
    assert_eq!(state.baggage_value("a").as_deref(), Some("first"));
    assert_eq!(state.baggage_value("b").as_deref(), Some("plain"));
    // Ключи сравниваются точно: регистр не нормализуется.
    assert_eq!(state.baggage_value("A"), None);
    assert_eq!(
        baggage_value(header, "a").as_deref(),
        Some("first"),
        "свободная функция следует тем же правилам"
    );
}

#[test]
fn baggage_rejects_malformed_percent_and_enforces_limits() {
    for value in [
        "%",
        "%2",
        "%ZZ",
        "%G1",
        "with space",
        "quote\"x",
        "slash\\x",
    ] {
        assert_eq!(
            decode_baggage_value(value),
            None,
            "невалидное значение baggage должно отклоняться: {value:?}"
        );
    }
    for header in [
        "a=%",
        "a=%2",
        "a=%GG",
        "a=b;prop=%GG",
        "a=b;prop=%2",
        "a=hello world",
        "a=quote\"x",
        "a=slash\\x",
    ] {
        assert!(validate_baggage(header).is_none(), "{header:?}");
        assert!(baggage_iter(header).is_none(), "{header:?}");
        assert_eq!(baggage_value(header, "a"), None, "{header:?}");
    }
    // Ровно 4096 байт допустимы, на байт больше — заголовок отбрасывается.
    let exact = format!("a={}", "b".repeat(4094));
    assert_eq!(exact.len(), 4096);
    assert_eq!(validate_baggage(&exact).as_deref(), Some(exact.as_str()));
    assert!(baggage_iter(&exact).is_some());
    let over = format!("{exact}b");
    assert_eq!(over.len(), 4097);
    assert!(validate_baggage(&over).is_none());
    assert!(baggage_iter(&over).is_none());
    // 180 членов — предел, 181 отклоняется.
    let max_members = (0..180)
        .map(|index| format!("k{index}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(baggage_iter(&max_members).unwrap().count(), 180);
    let too_many = format!("{max_members},k180=v");
    assert!(baggage_iter(&too_many).is_none());
}

#[test]
fn tracestate_vendor_merge_follows_w3c_mutation_rules() {
    // Нет входящего tracestate — создаётся только собственная запись.
    assert_eq!(
        merge_tracestate(None, "nginr=own").as_deref(),
        Some("nginr=own")
    );
    // Входящий tracestate сохраняет порядок остальных vendor-ов.
    assert_eq!(
        merge_tracestate(Some("rojo=1,congo=2"), "nginr=own").as_deref(),
        Some("nginr=own,rojo=1,congo=2")
    );
    // Свой ключ удаляется из старой позиции и вставляется в начало с новым
    // значением; порядок остальных не меняется.
    assert_eq!(
        merge_tracestate(Some("rojo=1,nginr=old,congo=2"), "nginr=new").as_deref(),
        Some("nginr=new,rojo=1,congo=2")
    );
    assert_eq!(
        merge_tracestate(Some("rojo=1,congo=2"), "nginr=new").as_deref(),
        Some("nginr=new,rojo=1,congo=2")
    );
    // Tenant@system — допустимый ключ vendor-а.
    assert_eq!(
        validate_tracestate_vendor(" tenant@system = v ").as_deref(),
        None
    );
    assert_eq!(
        validate_tracestate_vendor(" tenant@system=v ").as_deref(),
        Some("tenant@system=v")
    );
    assert_eq!(
        merge_tracestate(None, "tenant@system=v").as_deref(),
        Some("tenant@system=v")
    );
    // Невалидный vendor или входящий tracestate отклоняется без мутации.
    for vendor in [
        "",
        "nginr",
        "=v",
        "nginr=",
        "NGINR=v",
        "1nginr=v",
        "a=1,b=2",
        "a=1,a=2",
        "a=1=2",
        "a=bad\tvalue",
        "a=1\n",
        "tenant@=v",
        "@sys=v",
        "a=1;b=2",
    ] {
        assert_eq!(validate_tracestate_vendor(vendor), None, "{vendor:?}");
        assert_eq!(merge_tracestate(None, vendor), None, "{vendor:?}");
        assert_eq!(merge_tracestate(Some("rojo=1"), vendor), None, "{vendor:?}");
    }
    assert_eq!(merge_tracestate(Some("Bad=1"), "nginr=v"), None);
    assert_eq!(merge_tracestate(Some("rojo=1,rojo=2"), "nginr=v"), None);
    assert_eq!(merge_tracestate(Some(""), "nginr=v"), None);
    // Запись vendor-а длиннее 512 байт (как и входящий tracestate) не
    // принимается: валидация использует существующие правила tracestate.
    let oversized = format!("a={}", "b".repeat(511));
    assert!(oversized.len() > 512);
    assert_eq!(validate_tracestate_vendor(&oversized), None);
    assert_eq!(merge_tracestate(None, &oversized), None);
}

#[test]
fn tracestate_vendor_merge_enforces_member_limit_keeping_own() {
    let incoming = (0..32)
        .map(|index| format!("k{index:02}=v"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(
        validate_tracestate(&incoming).as_deref(),
        Some(incoming.as_str())
    );
    let merged = merge_tracestate(Some(&incoming), "nginx=own").unwrap();
    let members: Vec<&str> = merged.split(',').collect();
    assert_eq!(members.len(), 32);
    assert_eq!(members[0], "nginx=own");
    assert_eq!(members[1], "k00=v");
    assert_eq!(*members.last().unwrap(), "k30=v");
    assert!(
        !members.contains(&"k31=v"),
        "самая правая запись вытесняется"
    );
    assert!(merged.len() <= 512);
    assert_eq!(
        validate_tracestate(&merged).as_deref(),
        Some(merged.as_str())
    );

    // Если собственный ключ уже был среди 32, он не дублируется, а список
    // после заполнения всё равно ограничен 32 членам.
    let with_own = (0..32)
        .map(|index| {
            if index == 31 {
                "nginx=old".to_string()
            } else {
                format!("k{index:02}=v")
            }
        })
        .collect::<Vec<_>>()
        .join(",");
    let merged = merge_tracestate(Some(&with_own), "nginx=new").unwrap();
    let members: Vec<&str> = merged.split(',').collect();
    assert_eq!(members.len(), 32);
    assert_eq!(members[0], "nginx=new");
    assert_eq!(members[31], "k30=v");
    assert!(!merged.contains("nginx=old"));
}

#[test]
fn tracestate_vendor_merge_enforces_byte_limit_keeping_own() {
    // 31 член по 15 байт: 31*15 + 30 запятых = 495 байт.
    let incoming = (0..31)
        .map(|index| format!("k{index:02}=abcdefghijk"))
        .collect::<Vec<_>>()
        .join(",");
    assert_eq!(incoming.len(), 495);
    assert_eq!(
        validate_tracestate(&incoming).as_deref(),
        Some(incoming.as_str())
    );

    // own 16 байт + запятая = 17; 495 + 17 = ровно 512 — ничего не теряем.
    let exact_vendor = "nginr=0123456789";
    assert_eq!(exact_vendor.len(), 16);
    let merged = merge_tracestate(Some(&incoming), exact_vendor).unwrap();
    assert_eq!(merged.len(), 512);
    assert_eq!(merged.split(',').count(), 32);
    assert!(merged.starts_with("nginr=0123456789,k00="));
    assert!(merged.ends_with("k30=abcdefghijk"));
    assert_eq!(
        validate_tracestate(&merged).as_deref(),
        Some(merged.as_str())
    );

    // own 22 байта + запятая = 23; 495 + 23 = 518 > 512 — вытесняем самую
    // правую запись; own остаётся первой.
    let long_vendor = "nginr=0123456789abcdef";
    assert_eq!(long_vendor.len(), 22);
    let merged = merge_tracestate(Some(&incoming), long_vendor).unwrap();
    assert_eq!(merged.len(), 502);
    assert_eq!(merged.split(',').count(), 31);
    assert!(merged.starts_with("nginr=0123456789abcdef,k00="));
    assert!(merged.ends_with("k29=abcdefghijk"));
    assert!(!merged.contains("k30=abcdefghijk"));
    assert!(merged.len() <= 512);
    assert_eq!(
        validate_tracestate(&merged).as_deref(),
        Some(merged.as_str())
    );
}

#[test]
fn config_tracestate_vendor_default_valid_and_invalid() {
    let cfg = TraceConfig::parse(|_| Ok(None)).unwrap();
    assert_eq!(cfg.tracestate_vendor, None);
    assert_eq!(TraceConfig::default().tracestate_vendor, None);
    for empty in ["", "   ", "\t \t"] {
        let cfg = trace_config_from_env(&[("NGINR_TRACE_TRACESTATE_VENDOR", empty)]).unwrap();
        assert_eq!(cfg.tracestate_vendor, None, "{empty:?}");
    }
    let cfg = trace_config_from_env(&[("NGINR_TRACE_TRACESTATE_VENDOR", " nginr=v1 ")]).unwrap();
    assert_eq!(cfg.tracestate_vendor.as_deref(), Some("nginr=v1"));
    let cfg =
        trace_config_from_env(&[("NGINR_TRACE_TRACESTATE_VENDOR", "tenant@system=value_1-2/3")])
            .unwrap();
    assert_eq!(
        cfg.tracestate_vendor.as_deref(),
        Some("tenant@system=value_1-2/3")
    );

    let long_value = format!("a={}", "b".repeat(257));
    let long_key = format!("{}=v", "a".repeat(257));
    let oversized = format!("a={}", "b".repeat(511));
    for raw in [
        "nginr",
        "=v",
        "nginr=",
        "NGINR=v",
        "1nginr=v",
        "a=1,b=2",
        "a=1,a=2",
        "a=1=2",
        "a=bad\tvalue",
        "a=1\n",
        "tenant@=v",
        "@sys=v",
        "a=1;b=2",
        long_value.as_str(),
        long_key.as_str(),
        oversized.as_str(),
    ] {
        let err = trace_config_from_env(&[
            ("NGINR_TRACE_SAMPLE_PERCENT", "100"),
            ("NGINR_TRACE_TRACESTATE_VENDOR", raw),
        ])
        .unwrap_err();
        assert!(
            err.contains("NGINR_TRACE_TRACESTATE_VENDOR"),
            "ошибка должна называть переменную: {err}"
        );
    }
    let secret = "vendor=super-secret-value";
    let err = trace_config_from_env(&[("NGINR_TRACE_TRACESTATE_VENDOR", "Bad=super-secret-value")])
        .unwrap_err();
    assert!(!err.contains(secret));
    assert!(!err.contains("super-secret-value"));
}

#[tokio::test]
async fn vendor_entry_is_merged_into_root_and_inherited_by_children() {
    let (trace_id, remote_span, flags) = parse_traceparent(TRACEPARENT).unwrap();
    let remote = TraceContext::from_remote(trace_id, remote_span, flags).unwrap();
    let state = RemoteState::new(
        Some("rojo=1, nginr=old, congo=2"),
        Some("userId=alice%20smith;prop=1"),
    );
    let (root, captured) = build_test_root_full_with_vendor(
        "http.request",
        17,
        Some(remote),
        state,
        true,
        1_000,
        8,
        TraceTail::Errors,
        Some("nginr=new"),
    );
    let root_ctx = root.context();
    assert_eq!(
        root_ctx.tracestate.as_deref(),
        Some("nginr=new,rojo=1,congo=2")
    );
    assert_eq!(
        root_ctx.baggage.as_deref(),
        Some("userId=alice%20smith;prop=1")
    );
    assert_eq!(
        root_ctx.baggage_value("userId").as_deref(),
        Some("alice smith")
    );
    let scope_ctx = root_ctx.clone();
    let child_ctx = in_context(scope_ctx, async move {
        let child = start_child("upstream.proxy.attempt", SpanKind::Client);
        child.context()
    })
    .await;
    assert_eq!(
        child_ctx.tracestate.as_deref(),
        Some("nginr=new,rojo=1,congo=2")
    );
    assert_eq!(child_ctx.baggage, root_ctx.baggage);
    assert_eq!(
        child_ctx.baggage_value("userId").as_deref(),
        Some("alice smith")
    );
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    // Ни tracestate, ни baggage не попадают в OTLP-атрибуты.
    for span in &batches[0].spans {
        assert!(span.attributes.iter().all(|attribute| {
            !matches!(
                &attribute.value,
                AttributeValue::Str(text)
                    if text.contains("alice")
                        || text.contains("smith")
                        || text.contains("nginr")
                        || text.contains("rojo")
                        || text.contains("prop")
            )
        }));
    }

    // Без входящего tracestate, но с настроенным vendor-ом контекст получает
    // только собственную запись.
    let (root, _captured) = build_test_root_full_with_vendor(
        "http.request",
        18,
        None,
        RemoteState::default(),
        true,
        1_000,
        8,
        TraceTail::Errors,
        Some("nginr=solo"),
    );
    let context = root.context();
    assert_eq!(context.tracestate.as_deref(), Some("nginr=solo"));
    assert_eq!(context.baggage, None);
    assert_eq!(context.baggage_value("anything"), None);
    drop(root);
}

#[test]
fn tail_off_with_vendor_keeps_ids_state_and_sampling() {
    let state = RemoteState::new(Some("rojo=1"), Some("a=hello%20world"));
    let (root, captured) = build_test_root_full_with_vendor(
        "http.request",
        19,
        None,
        state,
        false,
        0,
        8,
        TraceTail::Off,
        Some("nginr=own"),
    );
    let context = root.context();
    assert!(context.is_valid());
    assert_ne!(context.trace_id, [0; 16]);
    assert_ne!(context.span_id, [0; 8]);
    assert!(!context.sampled);
    assert_eq!(context.flags, 0);
    assert!(!root.is_recording());
    assert_eq!(context.tracestate.as_deref(), Some("nginr=own,rojo=1"));
    assert_eq!(context.baggage_value("a").as_deref(), Some("hello world"));
    assert!(parse_traceparent(&context.traceparent()).is_some());
    root.finish();
    assert!(exported(&captured).is_empty());
}

#[test]
fn baggage_values_and_properties_never_reach_attributes_or_logs() {
    use std::io;

    #[derive(Clone, Default)]
    struct LogCapture(Arc<std::sync::Mutex<Vec<u8>>>);
    struct Writer<'a>(std::sync::MutexGuard<'a, Vec<u8>>);
    impl io::Write for Writer<'_> {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for LogCapture {
        type Writer = Writer<'a>;
        fn make_writer(&'a self) -> Self::Writer {
            Writer(self.0.lock().unwrap())
        }
    }

    let log_capture = LogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    tracing::subscriber::with_default(subscriber, || {
        let baggage = "userId=s3cr3t-value%20tail;prop=visible-prop-value";
        let state = RemoteState::new(Some("rojo=1"), Some(baggage));
        let (root, captured) = build_test_root_full_with_vendor(
            "http.request",
            20,
            None,
            state,
            true,
            1_000,
            8,
            TraceTail::Errors,
            Some("acme=vendor-secret-789"),
        );
        let context = root.context();
        assert_eq!(
            context.baggage_value("userId").as_deref(),
            Some("s3cr3t-value tail")
        );
        let entries: Vec<BaggageEntry> = context.baggage_iter().collect();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].value, "s3cr3t-value tail");
        let child = root.start_child("child", SpanKind::Internal);
        assert_eq!(
            child.context().baggage_value("userId").as_deref(),
            Some("s3cr3t-value tail")
        );
        child.finish();
        root.finish();
        let batches = exported(&captured);
        assert_eq!(batches.len(), 1);
        let json = String::from_utf8(otlp_json(&batches, "svc")).unwrap();
        for forbidden in [
            "s3cr3t-value",
            "s3cr3t-value tail",
            "visible-prop-value",
            "userId",
            "acme",
            "vendor-secret-789",
            "rojo",
        ] {
            assert!(
                !json.contains(forbidden),
                "значение propagation не должно попадать в OTLP: {forbidden}"
            );
        }
    });
    let logs = String::from_utf8(log_capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.is_empty(),
        "чтение baggage не должно логировать значения: {logs}"
    );
}

/// Строковый литерал Rust, начинающийся с кавычки в позиции `start`.
fn string_literal_at(source: &str, start: usize) -> Option<String> {
    let bytes = source.as_bytes();
    if bytes.get(start) != Some(&b'"') {
        return None;
    }
    let mut literal = String::new();
    let mut index = start + 1;
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => {
                index += 1;
                if index >= bytes.len() {
                    return None;
                }
                literal.push(char::from(bytes[index]));
                index += 1;
            }
            b'"' => return Some(literal),
            byte => {
                literal.push(char::from(byte));
                index += 1;
            }
        }
    }
    None
}

fn key_literal_from(source: &str, start: usize) -> Option<String> {
    let tail = &source[start..];
    let trimmed = tail.trim_start();
    let skipped = tail.len() - trimmed.len();
    trimmed
        .starts_with('"')
        .then(|| string_literal_at(source, start + skipped))
        .flatten()
}

/// Все литералы ключей в `set_str`/`set_i64`/`set_bool` и `Attribute { key: ... }`.
fn attribute_key_literals(source: &str) -> std::collections::BTreeSet<String> {
    let mut keys = std::collections::BTreeSet::new();
    for method in [".set_str", ".set_i64", ".set_bool"] {
        for (position, _) in source.match_indices(method) {
            let tail = &source[position + method.len()..];
            let trimmed = tail.trim_start();
            if !trimmed.starts_with('(') {
                continue;
            }
            let parenthesis = tail.len() - trimmed.len();
            let argument = position + method.len() + parenthesis + 1;
            if let Some(key) = key_literal_from(source, argument) {
                keys.insert(key);
            }
        }
    }
    // Централизованные конструкторы атрибутов (root request_id и будущие
    // прямые вызовы из trace::model) тоже считаются точками эмиссии.
    for helper in ["attr_str(", "attr_i64(", "attr_bool("] {
        for (position, _) in source.match_indices(helper) {
            if let Some(key) = key_literal_from(source, position + helper.len()) {
                keys.insert(key);
            }
        }
    }
    for (position, _) in source.match_indices("Attribute {") {
        let body_start = position + "Attribute {".len();
        let body = &source[body_start..];
        let Some(close) = body.find('}') else {
            continue;
        };
        let Some(key_field) = body[..close].find("key:") else {
            continue;
        };
        if let Some(key) = key_literal_from(source, body_start + key_field + "key:".len()) {
            keys.insert(key);
        }
    }
    keys
}

fn collect_attribute_source_files(
    directory: &std::path::Path,
    files: &mut Vec<std::path::PathBuf>,
) {
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_attribute_source_files(&path, files);
        } else if path.extension().is_some_and(|extension| extension == "rs") {
            files.push(path);
        }
    }
}

fn emitted_attribute_keys() -> std::collections::BTreeSet<String> {
    let source_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    collect_attribute_source_files(&source_root, &mut files);
    let mut keys = std::collections::BTreeSet::new();
    for path in files {
        let relative = path.strip_prefix(&source_root).unwrap();
        let is_test_file = relative.file_name().is_some_and(|name| name == "tests.rs")
            || relative
                .components()
                .any(|component| component.as_os_str() == "tests");
        if is_test_file {
            continue;
        }
        let source = std::fs::read_to_string(&path).unwrap();
        keys.extend(attribute_key_literals(&source));
    }
    keys
}

#[test]
fn attribute_allowlist_covers_all_emitters() {
    let allowed: std::collections::BTreeSet<&str> =
        ALLOWED_ATTRIBUTE_KEYS.iter().copied().collect();
    assert_eq!(
        allowed.len(),
        ALLOWED_ATTRIBUTE_KEYS.len(),
        "дубликаты в ALLOWED_ATTRIBUTE_KEYS"
    );
    assert!(
        ALLOWED_ATTRIBUTE_KEYS
            .windows(2)
            .all(|pair| pair[0] < pair[1]),
        "ALLOWED_ATTRIBUTE_KEYS должен быть строго отсортирован"
    );
    for key in ALLOWED_ATTRIBUTE_KEYS {
        assert!(
            is_allowed_attribute(key),
            "ключ из allowlist отвергнут: {key}"
        );
        assert!(
            !super::attributes::is_sensitive_attribute_name(key),
            "чувствительное имя в allowlist: {key}"
        );
    }

    let emitted = emitted_attribute_keys();
    let missing: Vec<&String> = emitted
        .iter()
        .filter(|key| !allowed.contains(key.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "литералы ключей атрибутов отсутствуют в ALLOWED_ATTRIBUTE_KEYS: {missing:?}"
    );
    assert!(
        emitted.contains("request_id"),
        "сканер должен видеть атрибут root-спана request_id"
    );
    let unused: Vec<&str> = ALLOWED_ATTRIBUTE_KEYS
        .iter()
        .copied()
        .filter(|key| !emitted.contains(*key))
        .collect();
    assert_eq!(
        unused,
        vec!["http.status_code"],
        "в allowlist есть неиспользуемые ключи (кроме исторического http.status_code)"
    );
}

#[test]
fn sensitive_attribute_names_are_rejected_in_any_spelling() {
    const NAMES: &[&str] = &[
        "authorization",
        "Authorization",
        "AUTHORIZATION",
        "proxy-authorization",
        "http.request.header.authorization",
        "cookie",
        "Cookie",
        "set-cookie",
        "Set-Cookie",
        "http.request.cookie",
        "token",
        "access_token",
        "access-token",
        "id_token",
        "jwt",
        "secret",
        "client.secret",
        "password",
        "passwd",
        "pwd",
        "api_key",
        "api-key",
        "apikey",
        "x-api-key",
        "credentials",
        "query",
        "url.query",
        "query_string",
        "args",
        "url.args",
        "userinfo",
        "url.userinfo",
    ];
    for name in NAMES {
        assert!(
            super::attributes::is_sensitive_attribute_name(name),
            "имя не распознано как чувствительное: {name}"
        );
        assert!(!is_allowed_attribute(name), "имя разрешено: {name}");
    }

    let canary = "CANARY-sensitive-attribute-42";
    let (mut root, captured) = build_test_root("http.request", 77, None, true, 1_000, 8);
    for name in NAMES {
        root.set_str(name, canary);
        root.set_i64(name, 1);
        root.set_bool(name, true);
    }
    root.finish();
    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    for span in &batches[0].spans {
        for attribute in &span.attributes {
            assert!(
                !NAMES.contains(&attribute.key),
                "чувствительный ключ записан в SpanData: {}",
                attribute.key
            );
            assert!(
                is_allowed_attribute(attribute.key),
                "неразрешённый ключ записан в SpanData: {}",
                attribute.key
            );
        }
    }
    let json = String::from_utf8(otlp_json(&batches, "svc")).unwrap();
    assert!(!json.contains(canary), "canary утёк в OTLP JSON");
    assert!(
        find_subslice(&otlp_protobuf(&batches, "svc"), canary.as_bytes()).is_none(),
        "canary утёк в OTLP protobuf"
    );
}

#[test]
fn unsafe_string_attribute_values_are_dropped_whole() {
    const UNSAFE: &[(&str, &str)] = &[
        ("url.path", "/search?token=CANARY-query-1"),
        ("url.path", "/search#access_token=CANARY-fragment-1"),
        ("url.path", "/line\nbreak-CANARY-control-1"),
        ("url.path", "/carriage\rreturn-CANARY-control-2"),
        (
            "upstream.peer",
            "http://user:CANARY-userinfo-1@example.test:80",
        ),
        ("upstream", "//user:CANARY-userinfo-2@example.test/x"),
        ("domain", "authorization: Bearer CANARY-auth-value-1"),
        ("domains", "Cookie: session=CANARY-cookie-value-1"),
        ("error.kind", "password=CANARY-password-1"),
        ("error.kind", "token CANARY-token-1"),
        ("reason", "Basic CANARY-basic-1"),
        ("side", "secret=CANARY-secret-1"),
        ("operation", "Bearer CANARY-bearer-1"),
        ("gzip.reason", "secret CANARY-secret-2"),
    ];
    for (key, value) in UNSAFE {
        let (mut root, captured) = build_test_root("http.request", 78, None, true, 1_000, 8);
        root.set_str(key, *value);
        root.finish();
        let batches = exported(&captured);
        let span = &batches[0].spans[0];
        assert!(
            attr(span, key).is_none(),
            "{key} принял небезопасное значение {value:?}"
        );
        let json = String::from_utf8(otlp_json(&batches, "svc")).unwrap();
        assert!(
            !json.contains("CANARY"),
            "{key} пропустил canary в OTLP JSON: {value:?}"
        );
    }

    const SAFE: &[(&str, &str)] = &[
        ("http.request.method", "GET"),
        ("url.path", "/user@example.test/safe"),
        ("url.scheme", "https"),
        ("network.protocol.version", "HTTP/1.1"),
        ("client.address", "127.0.0.1"),
        ("server.address", "example.test"),
        ("upstream.peer", "127.0.0.1:8080"),
        ("error.kind", "upstream_reset"),
        ("domain", "example.test"),
        ("gzip.reason", "accepted"),
        ("side", "in"),
        ("operation", "rotate90"),
        ("rewrite.effect", "last"),
    ];
    let (mut root, captured) = build_test_root("http.request", 79, None, true, 1_000, 32);
    for (key, value) in SAFE {
        root.set_str(key, *value);
    }
    root.set_i64("http.response.status_code", 503);
    root.set_bool("background", true);
    // Зарезервированные/неизвестные ключи и неизвестные типы отбрасываются.
    root.set_str("outcome", "user-outcome");
    root.set_i64("duration_ms", 123);
    root.set_i64("custom.counter", 1);
    root.set_bool("custom.flag", true);
    root.finish();
    let batches = exported(&captured);
    let span = &batches[0].spans[0];
    for (key, value) in SAFE {
        assert_eq!(
            attr(span, key),
            Some(&AttributeValue::Str((*value).to_string())),
            "безопасный атрибут {key} потерян"
        );
    }
    assert_eq!(
        attr(span, "http.response.status_code"),
        Some(&AttributeValue::Int(503))
    );
    assert_eq!(attr(span, "background"), Some(&AttributeValue::Bool(true)));
    for key in ["outcome", "duration_ms", "custom.counter", "custom.flag"] {
        assert!(attr(span, key).is_none(), "запрещённый ключ записан: {key}");
    }
    assert!(
        span.attributes
            .iter()
            .all(super::attributes::is_exportable_attribute),
        "SpanData содержит неэкспортируемый атрибут"
    );

    // Даже прямое заполнение публичного SpanData не обходит политику в OTLP.
    let mut direct = batches[0].clone();
    let mut span = direct.spans[0].clone();
    span.attributes.extend([
        Attribute {
            key: "authorization",
            value: AttributeValue::Str("Bearer CANARY-direct-auth".to_string()),
        },
        Attribute {
            key: "url.path",
            value: AttributeValue::Str("/x?token=CANARY-direct-query".to_string()),
        },
        Attribute {
            key: "outcome",
            value: AttributeValue::Str("CANARY-direct-outcome".to_string()),
        },
    ]);
    assert!(!span
        .attributes
        .iter()
        .all(super::attributes::is_exportable_attribute));
    direct.spans = vec![span];
    let json = String::from_utf8(otlp_json(&[direct.clone()], "svc")).unwrap();
    assert!(
        !json.contains("CANARY-direct"),
        "OTLP JSON обошёл политику атрибутов"
    );
    assert!(
        find_subslice(&otlp_protobuf(&[direct], "svc"), b"CANARY-direct").is_none(),
        "OTLP protobuf обошёл политику атрибутов"
    );
}

#[tokio::test]
async fn secret_canaries_never_reach_exported_otlp() {
    const CANARIES: &[&str] = &[
        "CANARY-auth-91",
        "CANARY-cookie-92",
        "CANARY-query-93",
        "CANARY-body-94",
        "CANARY-password-95",
        "CANARY-userinfo-96",
        "CANARY-header-97",
    ];
    let state = RemoteState::new(
        Some("other=CANARY-query-93"),
        Some("session=CANARY-body-94"),
    );
    let (mut root, captured) = build_test_root_full_with_vendor(
        "http.request",
        80,
        None,
        state,
        true,
        1_000,
        16,
        TraceTail::Errors,
        Some("nginr=CANARY-password-95"),
    );
    root.set_str("http.request.method", "POST");
    root.set_str("authorization", "Bearer CANARY-auth-91");
    root.set_str("cookie", "session=CANARY-cookie-92");
    root.set_str("url.path", "/search?access_token=CANARY-query-93");
    root.set_str("domain", "authorization: CANARY-header-97");
    root.set_str("error.kind", "password=CANARY-password-95");
    root.set_str("upstream", "http://user:CANARY-userinfo-96@example.test:80");
    root.set_bool("background", true);
    let scope = root.context();
    in_context(scope, async {
        let mut child = start_child("upstream.proxy.attempt", SpanKind::Client);
        child.set_str("upstream.peer", "127.0.0.1:8080");
        child.set_i64("http.response.status_code", 502);
        child.set_str("authorization", "Bearer CANARY-auth-91");
        child.set_str("cookie", "session=CANARY-cookie-92");
        child.record_error("upstream_reset");
        child.finish();
    })
    .await;
    root.finish();

    let batches = exported(&captured);
    assert_eq!(batches.len(), 1);
    assert_eq!(batches[0].spans.len(), 2);
    let mut exported_attributes = 0usize;
    for span in &batches[0].spans {
        for attribute in &span.attributes {
            exported_attributes += 1;
            assert!(
                super::attributes::is_exportable_attribute(attribute),
                "неэкспортируемый атрибут в SpanData: {}",
                attribute.key
            );
        }
    }
    assert!(
        exported_attributes >= 6,
        "безопасные атрибуты должны были сохраниться"
    );
    let root_data = batches[0]
        .spans
        .iter()
        .find(|span| span.name == "http.request")
        .unwrap();
    let child_data = batches[0]
        .spans
        .iter()
        .find(|span| span.name == "upstream.proxy.attempt")
        .unwrap();
    assert_eq!(
        attr(root_data, "http.request.method"),
        Some(&AttributeValue::Str("POST".to_string()))
    );
    assert_eq!(
        attr(child_data, "upstream.peer"),
        Some(&AttributeValue::Str("127.0.0.1:8080".to_string()))
    );

    let json = String::from_utf8(otlp_json(&batches, "svc")).unwrap();
    let protobuf = otlp_protobuf(&batches, "svc");
    for canary in CANARIES {
        assert!(!json.contains(canary), "canary утёк в OTLP JSON: {canary}");
        assert!(
            find_subslice(&protobuf, canary.as_bytes()).is_none(),
            "canary утёк в OTLP protobuf: {canary}"
        );
    }
}

#[derive(Clone, Default)]
struct TestLogCapture(Arc<std::sync::Mutex<Vec<u8>>>);

struct TestLogWriter<'a>(std::sync::MutexGuard<'a, Vec<u8>>);

impl std::io::Write for TestLogWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for TestLogCapture {
    type Writer = TestLogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        TestLogWriter(self.0.lock().unwrap())
    }
}

#[tokio::test]
async fn export_debug_logs_omit_collector_body_canaries() {
    use tokio::io::AsyncWriteExt;
    const CANARY: &str = "CANARY-collector-response-body-7a1f";
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.unwrap();
        let (_head, _body) = read_http_request(&mut stream).await;
        let response = format!(
            "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{CANARY}",
            CANARY.len()
        );
        stream.write_all(response.as_bytes()).await.unwrap();
        stream.flush().await.unwrap();
    });
    let counters: &'static Counters = Box::leak(Box::new(Counters::default()));
    let (tx, rx) = mpsc::channel::<TraceBatch>(8);
    assert!(offer(&tx, counters, single_sample_batch()));
    drop(tx);
    let log_capture = TestLogCapture::default();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(log_capture.clone())
        .with_ansi(false)
        .with_max_level(tracing::Level::TRACE)
        .finish();
    let guard = tracing::subscriber::set_default(subscriber);
    tokio::time::timeout(
        Duration::from_secs(5),
        run_worker(rx, worker_config(address, counters)),
    )
    .await
    .expect("worker не завершился по таймауту");
    drop(guard);
    server.await.unwrap();
    let logs = String::from_utf8(log_capture.0.lock().unwrap().clone()).unwrap();
    assert!(
        logs.contains("OTLP: экспорт не удался"),
        "ожидался debug-лог отказа экспорта: {logs}"
    );
    assert!(
        !logs.contains(CANARY),
        "тело ответа коллектора не должно попадать в debug-лог: {logs}"
    );
}
