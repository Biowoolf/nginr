//! Одна попытка gRPC-запроса и решение о повторе: классификация неуспеха, заголовки попытки, settle.

use super::*;

#[derive(Clone, Copy)]
pub(super) enum Fail {
    Timeout,
    Error,
    Limit,
    Bad,
}

pub(super) struct Miss {
    pub(super) fail: Fail,
    pub(super) sent: bool,
}

pub(super) fn status_of(fail: Fail) -> StatusCode {
    match fail {
        Fail::Timeout => StatusCode::GATEWAY_TIMEOUT,
        Fail::Error => StatusCode::BAD_GATEWAY,
        Fail::Limit => StatusCode::PAYLOAD_TOO_LARGE,
        Fail::Bad => StatusCode::BAD_REQUEST,
    }
}

pub(super) fn may_retry(miss: &Miss, replay: &Option<Bytes>, grpc: &Grpc) -> bool {
    let allowed = match miss.fail {
        Fail::Timeout => grpc.next_timeout,
        Fail::Error => grpc.next_error,
        Fail::Limit | Fail::Bad => false,
    };
    if !allowed {
        return false;
    }
    if !miss.sent {
        return true;
    }
    grpc.next_non_idempotent && replay.is_some()
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn try_one(
    grpc: &Grpc,
    addr: SocketAddr,
    index: usize,
    addrs_count: usize,
    ctx: &Ctx,
    ask: &Ask<'_>,
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
) -> Result<Response<RespBody>, Miss> {
    GrpcPool::add(&grpc.pool.attempts_total, 1);
    let attempt_span = trace::start_child("upstream.grpc.attempt", SpanKind::Client);
    let mut attempt = if attempt_span.is_recording() {
        Some(attempt_span)
    } else {
        None
    };
    let attempt_ctx = attempt.as_ref().map(Span::context);
    if let Some(span) = attempt.as_mut() {
        span.set_i64("attempt", index as i64 + 1);
        span.set_i64("upstream.addrs_count", addrs_count as i64);
        span.set_i64("upstream.peer.index", index as i64);
    }
    let uri = match upstream_uri(grpc.tls.is_some(), addr, ask.target) {
        Ok(uri) => uri,
        Err(()) => {
            finish_span(attempt.take(), TraceOutcome::Aborted);
            return Err(Miss {
                fail: Fail::Bad,
                sent: false,
            });
        }
    };
    let lease = match grpc.pool.sender(grpc, addr, attempt_ctx.as_ref()).await {
        Ok(lease) => lease,
        Err(error) => {
            finish_span(attempt.take(), outcome_for_fail(error.fail, error.kind));
            return Err(Miss {
                fail: error.fail,
                sent: false,
            });
        }
    };
    let generation = lease.generation;
    let reused = lease.reused;
    let mut sender = lease.sender;
    if let Some(span) = attempt.as_mut() {
        span.set_bool("reused_connection", reused);
        span.set_i64("pool_generation", generation as i64);
    }
    let mut send_headers_span = phase_span(attempt_ctx.as_ref(), "grpc.send_headers");
    let share = Share::new();
    let home = Arc::new(Mutex::new(None));
    let body = assemble_body(carried, replay, &share, &home, grpc, ctx.max_body);
    let mut headers = outgoing(ask.headers, grpc, ctx, addr);
    if let Some(trace_ctx) = attempt_ctx.as_ref() {
        if trace_ctx.is_recording() {
            // W3C-заголовки: traceparent текущей попытки + унаследованные
            // tracestate/baggage (если были во входящем контексте). При
            // выключенной трассировке/не-recording не вмешиваемся в headers.
            for (name, value) in [
                ("traceparent", Some(trace_ctx.traceparent())),
                ("tracestate", trace_ctx.tracestate.clone()),
                ("baggage", trace_ctx.baggage.clone()),
            ] {
                if let Some(value) = value {
                    if let Ok(value) = HeaderValue::from_str(&value) {
                        headers.insert(HeaderName::from_static(name), value);
                    }
                }
            }
        }
    }
    let mut request = Request::new(body);
    *request.method_mut() = ask.method.clone();
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    let headers_started = Instant::now();
    let send_future = sender.send_request(request);
    finish_span(send_headers_span.take(), TraceOutcome::Complete);
    let mut response_headers_span = phase_span(attempt_ctx.as_ref(), "grpc.response_headers");
    let result = timeout(grpc.read_timeout, send_future).await;
    let fail = match result {
        Ok(Ok(response)) => {
            let header_status = grpc_status(response.headers());
            if let Some(status) = header_status {
                if let Some(span) = response_headers_span.as_mut() {
                    span.set_i64("grpc.status", status);
                }
            }
            finish_span(response_headers_span.take(), TraceOutcome::Complete);
            grpc.pool.record_headers(headers_started);
            return Ok(to_client(
                response,
                grpc,
                ctx.http2,
                attempt.take(),
                attempt_ctx.clone(),
                header_status,
            ));
        }
        Ok(Err(err)) => {
            grpc.pool.evict(grpc, addr, generation);
            let fail = fail_from(&share, false);
            grpc.pool.record_send_failure(fail);
            match fail {
                Fail::Limit | Fail::Bad => {
                    finish_span(response_headers_span.take(), TraceOutcome::Aborted);
                    finish_span(attempt.take(), TraceOutcome::Aborted);
                }
                Fail::Timeout => {
                    finish_span(
                        response_headers_span.take(),
                        TraceOutcome::Timeout("send_timeout"),
                    );
                    finish_span(attempt.take(), TraceOutcome::Timeout("send_timeout"));
                }
                Fail::Error => {
                    let kind = if share.reason.load(Ordering::Acquire) == REASON_RESET {
                        "reset"
                    } else {
                        classify_h2_error(&err)
                    };
                    finish_span(response_headers_span.take(), TraceOutcome::Error(kind));
                    record_reset(attempt_ctx.as_ref(), kind, "headers");
                    finish_span(attempt.take(), TraceOutcome::Error(kind));
                }
            }
            fail
        }
        Err(_) => {
            grpc.pool.evict(grpc, addr, generation);
            let fail = fail_from(&share, true);
            grpc.pool.record_send_failure(fail);
            match fail {
                Fail::Limit | Fail::Bad => {
                    finish_span(response_headers_span.take(), TraceOutcome::Aborted);
                    finish_span(attempt.take(), TraceOutcome::Aborted);
                }
                _ => {
                    finish_span(
                        response_headers_span.take(),
                        TraceOutcome::Timeout("send_timeout"),
                    );
                    finish_span(attempt.take(), TraceOutcome::Timeout("send_timeout"));
                }
            }
            fail
        }
    };
    tokio::task::yield_now().await;
    let sent = share.sent.load(Ordering::Acquire);
    settle(carried, replay, &share, &home);
    Err(Miss { fail, sent })
}

pub(super) fn fail_from(share: &Share, elapsed: bool) -> Fail {
    match share.reason.load(Ordering::Acquire) {
        REASON_LIMIT => Fail::Limit,
        REASON_TIMEOUT => Fail::Timeout,
        REASON_RESET => Fail::Error,
        _ if elapsed => Fail::Timeout,
        _ => Fail::Error,
    }
}

pub(super) fn settle(
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
    share: &Share,
    home: &Mutex<Option<Incoming>>,
) {
    if !share.sent.load(Ordering::Acquire) {
        let mut guard = home.lock().unwrap_or_else(|err| err.into_inner());
        if let Some(saved) = guard.take() {
            *carried = Some(saved);
        }
    }
    let mut guard = share.replay.lock().unwrap_or_else(|err| err.into_inner());
    if let Some(bytes) = guard.take() {
        *replay = Some(bytes);
    }
}
