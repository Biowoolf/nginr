//! Потоковые тела gRPC: запрос с повтором, ответ с трейлерами, лимиты и таймауты чтения/записи.

use super::*;

pub(super) const REASON_NONE: u8 = 0;
pub(super) const REASON_TIMEOUT: u8 = 1;
pub(super) const REASON_LIMIT: u8 = 2;
pub(super) const REASON_RESET: u8 = 3;

pub(super) struct Share {
    pub(super) sent: AtomicBool,
    pub(super) reason: AtomicU8,
    pub(super) replay: Mutex<Option<Bytes>>,
}

impl Share {
    pub(super) fn new() -> Arc<Self> {
        Arc::new(Self {
            sent: AtomicBool::new(false),
            reason: AtomicU8::new(REASON_NONE),
            replay: Mutex::new(None),
        })
    }
}

pub(super) fn assemble_body(
    carried: &mut Option<Incoming>,
    replay: &mut Option<Bytes>,
    share: &Arc<Share>,
    home: &Arc<Mutex<Option<Incoming>>>,
    grpc: &Grpc,
    max_body: u64,
) -> ReqBody {
    let replay = replay.take();
    let stream = if replay.is_some() {
        None
    } else {
        carried.take()
    };
    ReqBody {
        stream,
        replay,
        left: max_body,
        timeout: grpc.send_timeout,
        sleep: None,
        share: Arc::clone(share),
        home: Arc::clone(home),
        copy: Vec::new(),
        copy_on: grpc.next_non_idempotent,
    }
}

pub(super) struct ReqBody {
    stream: Option<Incoming>,
    replay: Option<Bytes>,
    left: u64,
    timeout: Duration,
    sleep: Option<Pin<Box<Sleep>>>,
    share: Arc<Share>,
    home: Arc<Mutex<Option<Incoming>>>,
    copy: Vec<u8>,
    copy_on: bool,
}

impl Drop for ReqBody {
    fn drop(&mut self) {
        if self.share.sent.load(Ordering::Acquire) {
            return;
        }
        if let Some(incoming) = self.stream.take() {
            let mut guard = self.home.lock().unwrap_or_else(|err| err.into_inner());
            *guard = Some(incoming);
        }
        if let Some(bytes) = self.replay.take() {
            let mut guard = self
                .share
                .replay
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            *guard = Some(bytes);
        }
    }
}

impl ReqBody {
    fn fail(&self, reason: u8, kind: ErrorKind, text: &str) -> io::Error {
        self.share.reason.store(reason, Ordering::Release);
        io::Error::new(kind, text)
    }

    fn emit(&mut self, data: Bytes) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.sleep = None;
        if data.is_empty() {
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if data.len() as u64 > self.left {
            return Poll::Ready(Some(Err(self.fail(
                REASON_LIMIT,
                ErrorKind::InvalidData,
                "тело больше лимита",
            ))));
        }
        self.left -= data.len() as u64;
        if self.copy_on {
            self.copy.extend_from_slice(&data);
        }
        self.share.sent.store(true, Ordering::Release);
        Poll::Ready(Some(Ok(Frame::data(data))))
    }

    fn finish(&mut self) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        if self.copy_on && !self.copy.is_empty() {
            let bytes = Bytes::from(std::mem::take(&mut self.copy));
            let mut guard = self
                .share
                .replay
                .lock()
                .unwrap_or_else(|err| err.into_inner());
            *guard = Some(bytes);
        }
        Poll::Ready(None)
    }

    fn timed_out(&self) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        Poll::Ready(Some(Err(self.fail(
            REASON_TIMEOUT,
            ErrorKind::TimedOut,
            "таймаут",
        ))))
    }
}

impl Body for ReqBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.replay.take() {
            return this.emit(data);
        }
        if this.stream.is_none() {
            return this.finish();
        }
        if this.sleep.is_none() {
            this.sleep = Some(Box::pin(sleep(this.timeout)));
        }
        if let Some(wait) = this.sleep.as_mut() {
            if wait.as_mut().poll(cx).is_ready() {
                return this.timed_out();
            }
        }
        let Some(stream) = this.stream.as_mut() else {
            return this.finish();
        };
        match Pin::new(stream).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => this.finish(),
            Poll::Ready(Some(Err(_))) => Poll::Ready(Some(Err(this.fail(
                REASON_RESET,
                ErrorKind::ConnectionReset,
                "обрыв",
            )))),
            Poll::Ready(Some(Ok(frame))) => {
                if let Ok(data) = frame.into_data() {
                    this.emit(data)
                } else {
                    this.finish()
                }
            }
        }
    }
}

pub(super) struct UpBody {
    pub(super) inner: Incoming,
    pub(super) timeout: Duration,
    pub(super) sleep: Option<Pin<Box<Sleep>>>,
    pub(super) trailers: bool,
    pub(super) hide: Vec<String>,
    pub(super) trace: Option<GrpcBodyTrace>,
    /// Гистограмма `grpc_body_duration_ms`; стартует на заголовках ответа.
    pub(super) body_timer: crate::metrics::PhaseTimer,
}

pub(super) struct GrpcBodyTrace {
    pub(super) attempt: Option<Span>,
    pub(super) attempt_ctx: TraceContext,
    pub(super) body: Option<Span>,
}

impl GrpcBodyTrace {
    fn set_status(&mut self, status: i64) {
        if let Some(span) = self.attempt.as_mut() {
            span.set_i64("grpc.status", status);
        }
        if let Some(span) = self.body.as_mut() {
            span.set_i64("grpc.status", status);
        }
    }

    fn finish(&mut self, outcome: TraceOutcome) {
        if let TraceOutcome::Error(kind) = outcome {
            record_reset(Some(&self.attempt_ctx), kind, "body");
        }
        finish_span(self.body.take(), outcome);
        finish_span(self.attempt.take(), outcome);
    }

    fn complete(&mut self, status: Option<i64>) {
        if let Some(status) = status {
            self.set_status(status);
        }
        self.finish(TraceOutcome::Complete);
    }
}

impl Drop for GrpcBodyTrace {
    fn drop(&mut self) {
        if self.body.is_some() || self.attempt.is_some() {
            finish_span(self.body.take(), TraceOutcome::Aborted);
            finish_span(self.attempt.take(), TraceOutcome::Aborted);
        }
    }
}

impl Body for UpBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if this.sleep.is_none() {
                this.sleep = Some(Box::pin(sleep(this.timeout)));
            }
            if let Some(wait) = this.sleep.as_mut() {
                if wait.as_mut().poll(cx).is_ready() {
                    if let Some(trace) = this.trace.as_mut() {
                        trace.finish(TraceOutcome::Timeout("read_timeout"));
                    }
                    this.body_timer.finish();
                    return Poll::Ready(Some(Err(io::Error::new(ErrorKind::TimedOut, "таймаут"))));
                }
            }
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    if let Some(trace) = this.trace.as_mut() {
                        trace.complete(None);
                    }
                    this.body_timer.finish();
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(err))) => {
                    let kind = classify_h2_error(&err);
                    if let Some(trace) = this.trace.as_mut() {
                        trace.finish(TraceOutcome::Error(kind));
                    }
                    this.body_timer.finish();
                    return Poll::Ready(Some(Err(io::Error::new(
                        ErrorKind::ConnectionReset,
                        "обрыв",
                    ))));
                }
                Poll::Ready(Some(Ok(frame))) => {
                    this.sleep = None;
                    if frame.is_data() {
                        let data = match frame.into_data() {
                            Ok(data) => data,
                            Err(_) => continue,
                        };
                        return Poll::Ready(Some(Ok(Frame::data(data))));
                    }
                    if frame.is_trailers() {
                        let trailers = match frame.into_trailers() {
                            Ok(trailers) => trailers,
                            Err(_) => {
                                if let Some(trace) = this.trace.as_mut() {
                                    trace.complete(None);
                                }
                                this.body_timer.finish();
                                return Poll::Ready(None);
                            }
                        };
                        let status = grpc_status(&trailers);
                        if let Some(status) = status {
                            if let Some(trace) = this.trace.as_mut() {
                                trace.set_status(status);
                            }
                        }
                        if !this.trailers {
                            if let Some(trace) = this.trace.as_mut() {
                                trace.complete(None);
                            }
                            this.body_timer.finish();
                            return Poll::Ready(None);
                        }
                        let clean = strip(&trailers, &this.hide);
                        if clean.is_empty() {
                            if let Some(trace) = this.trace.as_mut() {
                                trace.complete(None);
                            }
                            this.body_timer.finish();
                            return Poll::Ready(None);
                        }
                        if let Some(trace) = this.trace.as_mut() {
                            trace.complete(None);
                        }
                        this.body_timer.finish();
                        return Poll::Ready(Some(Ok(Frame::trailers(clean))));
                    }
                }
            }
        }
    }
}
