use std::time::Duration;

use hyper::StatusCode;

use crate::trace::{self, Span, SpanKind};

use super::transport::Fail;
use super::App;

#[derive(Clone, Copy)]
pub(super) enum AppOutcome {
    Complete,
    Error(&'static str),
    Timeout(&'static str),
    Aborted,
}

pub(super) fn apply_outcome(span: &mut Span, outcome: AppOutcome) {
    match outcome {
        AppOutcome::Complete => {}
        AppOutcome::Error(kind) => span.record_error(kind),
        AppOutcome::Timeout(kind) => {
            span.record_error(kind);
            span.set_outcome("timeout");
        }
        AppOutcome::Aborted => span.set_outcome("aborted"),
    }
}

pub(super) fn finish_traced(mut span: Span, outcome: AppOutcome) {
    apply_outcome(&mut span, outcome);
    span.finish();
}

pub(super) fn usize_i64(value: usize) -> i64 {
    i64::try_from(value).unwrap_or(i64::MAX)
}

fn duration_millis(duration: Duration) -> i64 {
    i64::try_from(duration.as_millis()).unwrap_or(i64::MAX)
}

fn annotate_response(span: &mut Span, status: StatusCode, bytes: usize) {
    if span.is_recording() {
        span.set_i64("response.status_code", i64::from(status.as_u16()));
        span.set_i64("response.bytes", usize_i64(bytes));
    }
}

pub(super) fn outcome_for_failure(fail: Fail, kind: &'static str) -> AppOutcome {
    match fail {
        Fail::Timeout => AppOutcome::Timeout(kind),
        Fail::Error => AppOutcome::Error(kind),
        Fail::Limit => AppOutcome::Aborted,
    }
}

pub(super) fn outcome_for_io_fail(fail: Fail) -> AppOutcome {
    let kind = if fail == Fail::Timeout {
        "timeout"
    } else {
        "io"
    };
    outcome_for_failure(fail, kind)
}

/// Спан попытки `app.<kind>.attempt` и его дочерние фазовые спаны.
///
/// Соединение всегда новое и закрывается по завершении попытки (в том числе
/// при отмене future или ошибке), поэтому `app.release_connection` с исходом
/// `closed` создаётся и в `Drop`.
pub(super) struct AttemptTrace {
    span: Option<Span>,
    completed: bool,
}

impl AttemptTrace {
    pub(super) fn start(app: &App, index: usize, addrs_count: usize, request_bytes: usize) -> Self {
        let mut span = trace::start_child(app.kind.attempt_span(), SpanKind::Client);
        if span.is_recording() {
            span.set_str("app.kind", app.kind.as_str());
            span.set_i64(
                "attempt",
                i64::try_from(index.saturating_add(1)).unwrap_or(i64::MAX),
            );
            span.set_i64("upstream.addrs_count", usize_i64(addrs_count));
            span.set_i64("upstream.peer.index", usize_i64(index));
            span.set_i64("request.bytes", usize_i64(request_bytes));
            span.set_i64(
                "app.connect_timeout_ms",
                duration_millis(app.connect_timeout),
            );
            span.set_i64("app.send_timeout_ms", duration_millis(app.send_timeout));
            span.set_i64("app.read_timeout_ms", duration_millis(app.read_timeout));
        }
        Self {
            span: Some(span),
            completed: false,
        }
    }

    pub(super) fn child(&self, name: &'static str) -> Span {
        self.span
            .as_ref()
            .expect("attempt span is still active")
            .start_child(name, SpanKind::Client)
    }

    pub(super) fn record_response(&mut self, status: StatusCode, bytes: usize) {
        if let Some(span) = self.span.as_mut() {
            annotate_response(span, status, bytes);
        }
    }

    pub(super) fn finish(self, outcome: AppOutcome) {
        self.finish_with_release(outcome, "closed");
    }

    /// Завершить попытку, явно указав исход освобождения соединения:
    /// `closed` для закрытых/ошибочных попыток, `pooled` для возвращённого в
    /// idle-пул FastCGI-соединения.
    pub(super) fn finish_with_release(
        mut self,
        outcome: AppOutcome,
        release_outcome: &'static str,
    ) {
        if self.completed {
            return;
        }
        let release = self.child("app.release_connection");
        release.finish_with(release_outcome);
        self.completed = true;
        if let Some(mut span) = self.span.take() {
            apply_outcome(&mut span, outcome);
            span.finish();
        }
    }
}

impl Drop for AttemptTrace {
    fn drop(&mut self) {
        if self.completed {
            return;
        }
        self.completed = true;
        if let Some(parent) = self.span.as_ref() {
            let release = parent.start_child("app.release_connection", SpanKind::Client);
            release.finish_with("closed");
        }
        if let Some(mut span) = self.span.take() {
            span.set_outcome("aborted");
            span.finish();
        }
    }
}

/// Спан `app.response` и его фазовые дети `app.response_headers` /
/// `app.response_body`.
///
/// Заголовочная фаза начинается сразу после отправки запроса. Фаза тела
/// открывается только после получения заголовков (для FastCGI — CGI-заголовка
/// в потоке `FCGI_STDOUT`), поэтому при ошибке/таймауте до заголовков
/// `app.response_body` не создаётся. `finish` классифицирует исход для той
/// фазы, которая ещё открыта, и для общего `app.response`.
pub(super) struct ResponseTrace {
    response: Span,
    headers: Option<Span>,
    body: Option<Span>,
}

impl ResponseTrace {
    pub(super) fn start(attempt: &AttemptTrace) -> Self {
        let response = attempt.child("app.response");
        let headers = response.start_child("app.response_headers", SpanKind::Client);
        Self {
            response,
            headers: Some(headers),
            body: None,
        }
    }

    pub(super) fn is_recording(&self) -> bool {
        self.response.is_recording()
    }

    pub(super) fn headers_ready(&mut self, status: Option<StatusCode>, bytes_read: usize) {
        if let Some(mut headers) = self.headers.take() {
            if headers.is_recording() {
                if let Some(status) = status {
                    headers.set_i64("response.status_code", i64::from(status.as_u16()));
                }
                headers.set_i64("bytes_read", usize_i64(bytes_read));
            }
            finish_traced(headers, AppOutcome::Complete);
        }
        if self.body.is_none() {
            self.body = Some(
                self.response
                    .start_child("app.response_body", SpanKind::Client),
            );
        }
    }

    pub(super) fn body_ready(&mut self, payload_bytes: usize) {
        if let Some(mut body) = self.body.take() {
            if body.is_recording() {
                body.set_i64("response.bytes", usize_i64(payload_bytes));
            }
            finish_traced(body, AppOutcome::Complete);
        }
    }

    pub(super) fn finish(
        mut self,
        outcome: AppOutcome,
        status: Option<StatusCode>,
        payload_bytes: Option<usize>,
    ) {
        if let Some(mut headers) = self.headers.take() {
            apply_outcome(&mut headers, outcome);
            headers.finish();
        }
        if let Some(mut body) = self.body.take() {
            if let (true, Some(bytes)) = (body.is_recording(), payload_bytes) {
                body.set_i64("response.bytes", usize_i64(bytes));
            }
            apply_outcome(&mut body, outcome);
            body.finish();
        }
        if self.response.is_recording() {
            if let Some(status) = status {
                self.response
                    .set_i64("response.status_code", i64::from(status.as_u16()));
            }
            if let Some(bytes) = payload_bytes {
                self.response.set_i64("response.bytes", usize_i64(bytes));
            }
        }
        apply_outcome(&mut self.response, outcome);
        self.response.finish();
    }
}
