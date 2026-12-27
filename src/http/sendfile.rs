//! Ядерная отдача файла на обычном HTTP/1 без TLS.

use std::fs::File;
use std::io::{self, ErrorKind};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};

use bytes::Bytes;
use http_body_util::BodyExt;
use hyper::body::{Body, Frame, SizeHint};
use hyper::Response;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use super::RespBody;

tokio::task_local! {
    static PENDING: Arc<Mutex<Option<SendPlan>>>;
    static DONE: Arc<BodyDone>;
    static ENABLED: bool;
}

#[derive(Default)]
pub(crate) struct BodyDone {
    ready: AtomicBool,
    waker: Mutex<Option<Waker>>,
}

impl BodyDone {
    fn finish(&self) {
        self.ready.store(true, Ordering::SeqCst);
        if let Some(waker) = self
            .waker
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .take()
        {
            waker.wake();
        }
    }
}

#[derive(Clone)]
pub(crate) struct SendPlan {
    pub path: PathBuf,
    /// Корень, внутри которого должен остаться открытый файл.
    pub base: PathBuf,
    pub offset: u64,
    pub len: u64,
    pub max_chunk: u64,
}

#[derive(Clone)]
pub(crate) struct SendfileConn {
    pub sock: Option<Arc<std::net::TcpStream>>,
    pub plan: Arc<Mutex<Option<SendPlan>>>,
    pub done: Arc<BodyDone>,
}

impl Default for SendfileConn {
    fn default() -> Self {
        Self::plain(None)
    }
}

impl SendfileConn {
    pub(crate) fn plain(sock: Option<Arc<std::net::TcpStream>>) -> Self {
        Self {
            sock,
            plan: Arc::new(Mutex::new(None)),
            done: Arc::new(BodyDone::default()),
        }
    }
}

pub(crate) fn plain(sock: Option<Arc<std::net::TcpStream>>) -> SendfileConn {
    SendfileConn::plain(sock)
}

pub(crate) async fn scope_with<F, T>(
    plan: Arc<Mutex<Option<SendPlan>>>,
    done: Arc<BodyDone>,
    enabled: bool,
    fut: F,
) -> T
where
    F: std::future::Future<Output = T>,
{
    done.ready.store(false, Ordering::SeqCst);
    ENABLED
        .scope(enabled, DONE.scope(done, PENDING.scope(plan, fut)))
        .await
}

pub(crate) fn arm(plan: SendPlan) {
    let _ = PENDING.try_with(|slot| {
        *slot.lock().unwrap_or_else(|err| err.into_inner()) = Some(plan);
    });
}

fn take_plan(slot: &Arc<Mutex<Option<SendPlan>>>) -> Option<SendPlan> {
    slot.lock().unwrap_or_else(|err| err.into_inner()).take()
}

pub(crate) fn eligible(reply: &crate::config::Reply, head: bool, len: u64) -> bool {
    reply.core.sendfile
        && !head
        && len > 0
        && reply.limit_rate == 0
        && reply.slice == 0
        && !reply.gzip.on
        && reply.body.charset.is_none()
        && !reply.body.ssi
        && reply.body.sub_filters.is_empty()
        && reply.body.before.is_none()
        && reply.body.after.is_none()
        && reply.body.before_template.is_none()
        && reply.body.after_template.is_none()
        && ENABLED.try_with(|enabled| *enabled).unwrap_or(false)
}

pub(crate) fn attach(
    response: Response<RespBody>,
    base: &Path,
    path: &Path,
    offset: u64,
    len: u64,
    max_chunk: u64,
) -> Response<RespBody> {
    arm(SendPlan {
        path: path.to_path_buf(),
        base: base.to_path_buf(),
        offset,
        len,
        max_chunk: max_chunk.max(1),
    });
    let done = DONE
        .try_with(Arc::clone)
        .unwrap_or_else(|_| Arc::new(BodyDone::default()));
    let (mut parts, _) = response.into_parts();
    parts.headers.insert(
        hyper::header::CONTENT_LENGTH,
        hyper::header::HeaderValue::from_str(&len.to_string())
            .unwrap_or_else(|_| hyper::header::HeaderValue::from_static("0")),
    );
    Response::from_parts(parts, SendfileBody { len, done }.boxed())
}

struct SendfileBody {
    len: u64,
    done: Arc<BodyDone>,
}

impl Body for SendfileBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if self.done.ready.load(Ordering::SeqCst) {
            Poll::Ready(None)
        } else {
            *self
                .done
                .waker
                .lock()
                .unwrap_or_else(|err| err.into_inner()) = Some(cx.waker().clone());
            if self.done.ready.load(Ordering::SeqCst) {
                Poll::Ready(None)
            } else {
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.done.ready.load(Ordering::SeqCst)
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.len)
    }
}

pub(crate) struct SendfileIo<IO> {
    inner: IO,
    sock: Option<Arc<std::net::TcpStream>>,
    plan: Arc<Mutex<Option<SendPlan>>>,
    done: Arc<BodyDone>,
    headers: Vec<u8>,
    header_write: usize,
    headers_done: bool,
    file_sent: bool,
    kernel_sent: bool,
    corked: bool,
}

impl<IO> SendfileIo<IO> {
    pub(crate) fn new(inner: IO, conn: SendfileConn) -> Self {
        Self {
            inner,
            sock: conn.sock,
            plan: conn.plan,
            done: conn.done,
            headers: Vec::new(),
            header_write: 0,
            headers_done: false,
            file_sent: false,
            kernel_sent: false,
            corked: false,
        }
    }

    fn reset_response(&mut self) {
        self.headers.clear();
        self.header_write = 0;
        self.headers_done = false;
        self.file_sent = false;
        self.kernel_sent = false;
        self.uncork();
    }

    fn cork(&mut self) {
        if self.corked {
            return;
        }
        if let Some(sock) = self.sock.as_ref() {
            set_tcp_cork(sock, true);
            self.corked = true;
        }
    }

    fn uncork(&mut self) {
        if !self.corked {
            return;
        }
        if let Some(sock) = self.sock.as_ref() {
            set_tcp_cork(sock, false);
        }
        self.corked = false;
    }
}

impl<IO: AsyncWrite + Unpin> SendfileIo<IO> {
    fn write_vectored_as_bytes(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let mut joined = Vec::new();
        for buf in bufs {
            joined.extend_from_slice(buf);
        }
        Pin::new(&mut *self).poll_write(cx, &joined)
    }
}

impl<IO: AsyncRead + Unpin> AsyncRead for SendfileIo<IO> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for SendfileIo<IO> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.sock.is_none() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        self.cork();
        if self.headers_done && buf.starts_with(b"HTTP/") {
            self.reset_response();
        }
        if !self.headers_done {
            if find_header_end(&self.headers).is_none() {
                self.headers.extend_from_slice(buf);
                if find_header_end(&self.headers).is_none() {
                    return Poll::Ready(Ok(buf.len()));
                }
            }
            let end = find_header_end(&self.headers).expect("конец заголовков");
            while self.header_write < end {
                let start = self.header_write;
                let SendfileIo {
                    inner,
                    headers,
                    header_write,
                    ..
                } = &mut *self;
                match Pin::new(inner).poll_write(cx, &headers[start..end]) {
                    Poll::Ready(Ok(0)) => {
                        return Poll::Ready(Err(io::Error::new(
                            ErrorKind::WriteZero,
                            "заголовки sendfile",
                        )));
                    }
                    Poll::Ready(Ok(n)) => *header_write += n,
                    Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
                    Poll::Pending => return Poll::Pending,
                }
            }
            self.headers_done = true;
            if !self.file_sent {
                if let (Some(sock), Some(plan)) = (self.sock.clone(), take_plan(&self.plan)) {
                    if let Err(err) = send_plan(&sock, &plan) {
                        return Poll::Ready(Err(err));
                    }
                    self.kernel_sent = true;
                    self.done.finish();
                }
                self.file_sent = true;
            }
            if end < self.headers.len() && !self.kernel_sent {
                let rest = {
                    let SendfileIo { inner, headers, .. } = &mut *self;
                    Pin::new(inner).poll_write(cx, &headers[end..])
                };
                match rest {
                    Poll::Ready(Ok(_)) => {}
                    other => return other,
                }
            }
            self.headers.clear();
            return Poll::Ready(Ok(buf.len()));
        }
        if !self.file_sent {
            if let (Some(sock), Some(plan)) = (self.sock.clone(), take_plan(&self.plan)) {
                if let Err(err) = send_plan(&sock, &plan) {
                    return Poll::Ready(Err(err));
                }
                self.kernel_sent = true;
                self.done.finish();
            }
            self.file_sent = true;
        }
        if self.kernel_sent {
            return Poll::Ready(Ok(buf.len()));
        }
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        self.write_vectored_as_bytes(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.uncork();
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.uncork();
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

fn set_tcp_cork(sock: &std::net::TcpStream, on: bool) {
    #[cfg(any(target_os = "linux", target_os = "android", target_os = "fuchsia"))]
    {
        let _ = socket2::SockRef::from(sock).set_tcp_cork(on);
    }
    #[cfg(not(any(target_os = "linux", target_os = "android", target_os = "fuchsia")))]
    {
        let _ = (sock, on);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|at| at + 4)
}

fn canonical_under(path: &Path, base: &Path) -> bool {
    fn plain(path: &Path) -> PathBuf {
        #[cfg(windows)]
        {
            let raw = path.as_os_str().to_string_lossy();
            if let Some(rest) = raw.strip_prefix(r"\\?\") {
                if let Some(unc) = rest.strip_prefix(r"UNC\") {
                    return PathBuf::from(format!(r"\\{unc}"));
                }
                return PathBuf::from(rest);
            }
        }
        path.to_path_buf()
    }
    plain(path).starts_with(plain(base))
}

fn send_plan(sock: &std::net::TcpStream, plan: &SendPlan) -> io::Result<()> {
    let mut file = File::open(&plan.path)?;
    let real = std::fs::canonicalize(&plan.path)?;
    if !canonical_under(&real, &plan.base) {
        return Err(io::Error::new(
            ErrorKind::PermissionDenied,
            "файл вне корня",
        ));
    }
    let mut sent = 0u64;
    while sent < plan.len {
        let chunk = (plan.len - sent).min(plan.max_chunk) as usize;
        let offset = plan.offset + sent;
        let n = send_chunk(sock, &mut file, offset, chunk)?;
        if n == 0 {
            return Err(io::Error::new(ErrorKind::WriteZero, "sendfile"));
        }
        sent += n as u64;
    }
    Ok(())
}

#[cfg(unix)]
fn send_chunk(
    sock: &std::net::TcpStream,
    file: &mut File,
    offset: u64,
    count: usize,
) -> io::Result<usize> {
    let mut off = offset;
    rustix::fs::sendfile(sock, &*file, Some(&mut off), count).map_err(io::Error::from)
}

#[cfg(windows)]
fn send_chunk(
    sock: &std::net::TcpStream,
    file: &mut File,
    offset: u64,
    count: usize,
) -> io::Result<usize> {
    let count = u32::try_from(count).unwrap_or(u32::MAX);
    nginr_transmitfile::transmit_file(sock, file, offset, count).map(|n| n as usize)
}
