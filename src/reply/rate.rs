use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use hyper::body::{Body, Frame};
use hyper::HeaderMap;
use tokio::time::{sleep, Sleep};

use crate::http::RespBody;

const RATE_CHUNK: usize = 1024;
pub(super) struct Rated {
    inner: RespBody,
    rate: u64,
    free: u64,
    pending: Bytes,
    held: Option<Bytes>,
    sleep: Option<Pin<Box<Sleep>>>,
    done: bool,
    trailers: Option<HeaderMap>,
}

impl Rated {
    pub(super) fn new(inner: RespBody, rate: u64, free: u64) -> Self {
        Self {
            inner,
            rate,
            free,
            pending: Bytes::new(),
            held: None,
            sleep: None,
            done: false,
            trailers: None,
        }
    }

    fn delay_for(&mut self, len: u64) -> Duration {
        if self.rate == 0 || len == 0 {
            return Duration::ZERO;
        }
        let limited = if self.free >= len {
            self.free -= len;
            0
        } else {
            let limited = len - self.free;
            self.free = 0;
            limited
        };
        if limited == 0 {
            Duration::ZERO
        } else {
            Duration::from_nanos(limited.saturating_mul(1_000_000_000) / self.rate)
        }
    }
}

impl Body for Rated {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_pending() {
                return Poll::Pending;
            }
            this.sleep = None;
        }
        if let Some(chunk) = this.held.take() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        if this.pending.is_empty() && !this.done {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
                Poll::Ready(None) => this.done = true,
                Poll::Ready(Some(Ok(frame))) => match frame.into_data() {
                    Ok(data) => this.pending = data,
                    Err(frame) => {
                        this.done = true;
                        if let Ok(map) = frame.into_trailers() {
                            this.trailers = Some(map);
                        }
                    }
                },
            }
        }
        if this.pending.is_empty() {
            if let Some(map) = this.trailers.take() {
                return Poll::Ready(Some(Ok(Frame::trailers(map))));
            }
            return Poll::Ready(None);
        }
        let size = RATE_CHUNK.min(this.pending.len());
        let chunk = this.pending.split_to(size);
        let delay = this.delay_for(chunk.len() as u64);
        if delay.is_zero() {
            return Poll::Ready(Some(Ok(Frame::data(chunk))));
        }
        this.held = Some(chunk);
        let sleep = sleep(delay);
        this.sleep = Some(Box::pin(sleep));
        if let Some(sleep) = this.sleep.as_mut() {
            let _ = sleep.as_mut().poll(cx);
        }
        Poll::Pending
    }
}
