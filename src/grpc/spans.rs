//! Наблюдаемость gRPC: исходы спанов, фазовые спаны, классификация ошибок TLS/HTTP/2 и reset-события.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum TraceOutcome {
    Complete,
    Error(&'static str),
    Timeout(&'static str),
    Aborted,
}

pub(super) fn finish_span(span: Option<Span>, outcome: TraceOutcome) {
    let Some(mut span) = span else {
        return;
    };
    match outcome {
        TraceOutcome::Complete => span.finish(),
        TraceOutcome::Error(kind) => {
            span.record_error(kind);
            span.finish();
        }
        TraceOutcome::Timeout(kind) => {
            span.record_error(kind);
            span.finish_with("timeout");
        }
        TraceOutcome::Aborted => span.finish_with("aborted"),
    }
}

pub(super) fn outcome_for_fail(fail: Fail, kind: &'static str) -> TraceOutcome {
    match fail {
        Fail::Timeout => TraceOutcome::Timeout(kind),
        Fail::Error => TraceOutcome::Error(kind),
        Fail::Limit | Fail::Bad => TraceOutcome::Aborted,
    }
}

pub(super) fn phase_span(parent: Option<&TraceContext>, name: &'static str) -> Option<Span> {
    phase_span_with_kind(parent, name, SpanKind::Internal)
}

pub(super) fn phase_span_with_kind(
    parent: Option<&TraceContext>,
    name: &'static str,
    kind: SpanKind,
) -> Option<Span> {
    let parent = parent?;
    if !parent.is_recording() {
        return None;
    }
    let span = trace::start_child_with(parent, name, kind);
    span.is_recording().then_some(span)
}

pub(super) fn tls_handshake_error_kind(err: &io::Error) -> &'static str {
    if let Some(source) = err.get_ref() {
        if source.downcast_ref::<rustls::Error>().is_some() {
            return "tls";
        }
        let mut source = source.source();
        while let Some(error) = source {
            if error.downcast_ref::<rustls::Error>().is_some() {
                return "tls";
            }
            source = error.source();
        }
    }
    match err.kind() {
        ErrorKind::TimedOut => "timeout",
        ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::UnexpectedEof
        | ErrorKind::NotConnected => "connect_reset",
        _ => "tls",
    }
}

pub(super) fn record_reset(parent: Option<&TraceContext>, kind: &'static str, phase: &'static str) {
    let Some(mut span) = phase_span(parent, "grpc.reset") else {
        return;
    };
    span.set_str("phase", phase);
    span.record_error(kind);
    span.finish();
}

pub(super) fn classify_h2_error(err: &hyper::Error) -> &'static str {
    let mut source = std::error::Error::source(err);
    while let Some(error) = source {
        if let Some(h2) = error.downcast_ref::<h2::Error>() {
            return if h2.is_reset() {
                "reset"
            } else {
                "stream_error"
            };
        }
        source = error.source();
    }
    "stream_error"
}
