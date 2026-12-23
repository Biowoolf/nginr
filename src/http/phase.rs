//! Счётчики stub_status Reading/Writing/Waiting на одно HTTP-соединение.

use std::pin::Pin;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::extra::Live;

const READING: u8 = 0;
const WRITING: u8 = 1;
const WAITING: u8 = 2;
const DONE: u8 = 3;

pub(crate) struct PhaseGuard {
    live: Arc<Live>,
    state: AtomicU8,
}

impl PhaseGuard {
    pub(crate) fn enter_reading(live: Arc<Live>) -> Arc<Self> {
        live.reading.fetch_add(1, Ordering::Relaxed);
        Arc::new(Self {
            live,
            state: AtomicU8::new(READING),
        })
    }

    pub(crate) fn reading(&self) {
        self.transition(READING);
    }

    pub(crate) fn writing(&self) {
        self.transition(WRITING);
    }

    pub(crate) fn waiting(&self) {
        self.transition(WAITING);
    }

    fn transition(&self, next: u8) {
        loop {
            let prev = self.state.load(Ordering::SeqCst);
            if prev == next || prev == DONE {
                return;
            }
            if self
                .state
                .compare_exchange(prev, next, Ordering::SeqCst, Ordering::SeqCst)
                .is_ok()
            {
                Self::dec(&self.live, prev);
                Self::inc(&self.live, next);
                return;
            }
        }
    }

    fn inc(live: &Live, state: u8) {
        match state {
            READING => {
                live.reading.fetch_add(1, Ordering::Relaxed);
            }
            WRITING => {
                live.writing.fetch_add(1, Ordering::Relaxed);
            }
            WAITING => {
                live.waiting.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }

    fn dec(live: &Live, state: u8) {
        match state {
            READING => {
                live.reading.fetch_sub(1, Ordering::Relaxed);
            }
            WRITING => {
                live.writing.fetch_sub(1, Ordering::Relaxed);
            }
            WAITING => {
                live.waiting.fetch_sub(1, Ordering::Relaxed);
            }
            _ => {}
        }
    }
}

impl Drop for PhaseGuard {
    fn drop(&mut self) {
        let prev = self.state.swap(DONE, Ordering::SeqCst);
        if prev != DONE {
            Self::dec(&self.live, prev);
        }
    }
}

/// HTTP/1: запись ответа переводит в Writing; следующее чтение — Waiting,
/// пока не придут байты следующего запроса (тогда Reading).
pub(crate) struct PhaseIo<S> {
    inner: S,
    phase: Arc<PhaseGuard>,
    after_write: bool,
}

impl<S> PhaseIo<S> {
    pub(crate) fn new(inner: S, phase: Arc<PhaseGuard>) -> Self {
        Self {
            inner,
            phase,
            after_write: false,
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PhaseIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        if this.after_write {
            this.phase.waiting();
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().len() > before {
                    this.after_write = false;
                    this.phase.reading();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PhaseIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.phase.writing();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) if n > 0 => {
                this.after_write = true;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        this.phase.writing();
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Ready(Ok(n)) if n > 0 => {
                this.after_write = true;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                if this.after_write {
                    this.phase.waiting();
                }
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
