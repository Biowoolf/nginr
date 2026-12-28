//! Ядерная отдача файла на обычном HTTP/1 без TLS.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, ErrorKind};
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

pub(crate) struct SendPlan {
    pub file: File,
    pub offset: u64,
    pub len: u64,
    pub max_chunk: u64,
}

#[derive(Clone)]
pub(crate) struct SendfileConn {
    pub sock: Option<Arc<std::net::TcpStream>>,
    pub plan: Arc<Mutex<Option<SendPlan>>>,
    pub done: Arc<BodyDone>,
    heads: Arc<Mutex<VecDeque<bool>>>,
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
            heads: Arc::new(Mutex::new(VecDeque::new())),
        }
    }

    pub(crate) fn note_request(&self, head: bool) {
        self.heads
            .lock()
            .unwrap_or_else(|err| err.into_inner())
            .push_back(head);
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
    file: File,
    offset: u64,
    len: u64,
    max_chunk: u64,
) -> Response<RespBody> {
    arm(SendPlan {
        file,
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
    heads: Arc<Mutex<VecDeque<bool>>>,
    body: BodyFraming,
    response_done: bool,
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
            heads: conn.heads,
            body: BodyFraming::Complete,
            response_done: false,
        }
    }

    fn reset_response(&mut self) {
        self.headers.clear();
        self.header_write = 0;
        self.headers_done = false;
        self.file_sent = false;
        self.kernel_sent = false;
        self.body = BodyFraming::Complete;
        self.response_done = false;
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
        if self.response_done {
            self.reset_response();
        }
        if !self.headers_done {
            if self.headers.is_empty() && !(buf.starts_with(b"HTTP/") || b"HTTP/".starts_with(buf))
            {
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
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
            let status = response_status(&self.headers[..end]);
            let informational = (100..200).contains(&status) && status != 101;
            let head_request = {
                let mut heads = self.heads.lock().unwrap_or_else(|err| err.into_inner());
                if informational {
                    heads.front().copied().unwrap_or(false)
                } else {
                    heads.pop_front().unwrap_or(false)
                }
            };
            let framing = response_framing(&self.headers[..end], head_request);
            self.body = framing;
            if !self.file_sent {
                if let (Some(sock), Some(mut plan)) = (self.sock.clone(), take_plan(&self.plan)) {
                    if let Err(err) = send_plan(&sock, &mut plan) {
                        return Poll::Ready(Err(err));
                    }
                    self.kernel_sent = true;
                    self.done.finish();
                }
                self.file_sent = true;
            }
            if self.kernel_sent {
                self.response_done = true;
            } else if end < self.headers.len() {
                let rest = {
                    let SendfileIo { inner, headers, .. } = &mut *self;
                    Pin::new(inner).poll_write(cx, &headers[end..])
                };
                match rest {
                    Poll::Ready(Ok(_)) => {
                        let SendfileIo {
                            headers,
                            body,
                            response_done,
                            ..
                        } = &mut *self;
                        *response_done = body.consume(&headers[end..]);
                    }
                    other => return other,
                }
            } else {
                let done = self.body.consume(&[]);
                self.response_done = done;
            }
            self.headers.clear();
            return Poll::Ready(Ok(buf.len()));
        }
        if !self.file_sent {
            if let (Some(sock), Some(mut plan)) = (self.sock.clone(), take_plan(&self.plan)) {
                if let Err(err) = send_plan(&sock, &mut plan) {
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
        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(Ok(n)) => {
                let done = self.body.consume(&buf[..n]);
                self.response_done = done;
                Poll::Ready(Ok(n))
            }
            other => other,
        }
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

#[derive(Clone, Copy)]
enum BodyFraming {
    Complete,
    Length(u64),
    Chunked(Chunked),
    UntilClose,
}

impl BodyFraming {
    fn consume(&mut self, buf: &[u8]) -> bool {
        match self {
            BodyFraming::Complete => true,
            BodyFraming::UntilClose => false,
            BodyFraming::Length(left) => {
                let len = buf.len() as u64;
                if len >= *left {
                    *left = 0;
                    true
                } else {
                    *left -= len;
                    false
                }
            }
            BodyFraming::Chunked(chunked) => chunked.consume(buf),
        }
    }
}

#[derive(Clone, Copy)]
enum Chunked {
    Size { value: u64, ext: bool },
    SizeCr(u64),
    Data(u64),
    DataCr,
    DataLf,
    TrailerStart,
    TrailerLine,
    TrailerLineCr,
    TrailerEndCr,
    Done,
}

impl Chunked {
    fn new() -> Self {
        Chunked::Size {
            value: 0,
            ext: false,
        }
    }

    fn consume(&mut self, mut buf: &[u8]) -> bool {
        loop {
            if matches!(self, Chunked::Done) {
                return true;
            }
            if let Chunked::Data(rem) = *self {
                if buf.is_empty() {
                    return false;
                }
                let take = if (buf.len() as u64) < rem {
                    buf.len()
                } else {
                    rem as usize
                };
                buf = &buf[take..];
                let left = rem - take as u64;
                if left == 0 {
                    *self = Chunked::DataCr;
                } else {
                    *self = Chunked::Data(left);
                    return false;
                }
                continue;
            }
            let Some((&b, rest)) = buf.split_first() else {
                return matches!(self, Chunked::Done);
            };
            buf = rest;
            *self = match *self {
                Chunked::Size { value, ext } => {
                    if ext {
                        if b == b'\r' {
                            Chunked::SizeCr(value)
                        } else {
                            Chunked::Size { value, ext: true }
                        }
                    } else if b == b';' {
                        Chunked::Size { value, ext: true }
                    } else if b == b'\r' {
                        Chunked::SizeCr(value)
                    } else if let Some(digit) = hex_digit(b) {
                        Chunked::Size {
                            value: value.saturating_mul(16).saturating_add(digit as u64),
                            ext: false,
                        }
                    } else {
                        Chunked::Size { value, ext: false }
                    }
                }
                Chunked::SizeCr(value) => {
                    if b == b'\n' {
                        if value == 0 {
                            Chunked::TrailerStart
                        } else {
                            Chunked::Data(value)
                        }
                    } else {
                        Chunked::SizeCr(value)
                    }
                }
                Chunked::Data(_) => unreachable!(),
                Chunked::DataCr => {
                    if b == b'\r' {
                        Chunked::DataLf
                    } else {
                        Chunked::DataCr
                    }
                }
                Chunked::DataLf => {
                    if b == b'\n' {
                        Chunked::new()
                    } else {
                        Chunked::DataLf
                    }
                }
                Chunked::TrailerStart => {
                    if b == b'\r' {
                        Chunked::TrailerEndCr
                    } else {
                        Chunked::TrailerLine
                    }
                }
                Chunked::TrailerLine => {
                    if b == b'\r' {
                        Chunked::TrailerLineCr
                    } else {
                        Chunked::TrailerLine
                    }
                }
                Chunked::TrailerLineCr => {
                    if b == b'\n' {
                        Chunked::TrailerStart
                    } else {
                        Chunked::TrailerLine
                    }
                }
                Chunked::TrailerEndCr => {
                    if b == b'\n' {
                        Chunked::Done
                    } else {
                        Chunked::TrailerEndCr
                    }
                }
                Chunked::Done => return true,
            };
        }
    }
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn response_status(head: &[u8]) -> u16 {
    let Ok(text) = std::str::from_utf8(head) else {
        return 0;
    };
    text.split("\r\n")
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .unwrap_or(0)
}

fn response_framing(head: &[u8], head_request: bool) -> BodyFraming {
    let Ok(text) = std::str::from_utf8(head) else {
        return BodyFraming::UntilClose;
    };
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    if status == 101 {
        return BodyFraming::UntilClose;
    }
    if head_request || status == 204 || status == 304 || (100..200).contains(&status) {
        return BodyFraming::Complete;
    }
    let mut chunked = false;
    let mut length = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("transfer-encoding") {
            if value
                .split(',')
                .any(|part| part.trim().eq_ignore_ascii_case("chunked"))
            {
                chunked = true;
            }
        } else if name.eq_ignore_ascii_case("content-length") {
            if let Ok(value) = value.trim().parse::<u64>() {
                length = Some(value);
            }
        }
    }
    if chunked {
        BodyFraming::Chunked(Chunked::new())
    } else if let Some(0) = length {
        BodyFraming::Complete
    } else if let Some(length) = length {
        BodyFraming::Length(length)
    } else {
        BodyFraming::UntilClose
    }
}

fn send_plan(sock: &std::net::TcpStream, plan: &mut SendPlan) -> io::Result<()> {
    let mut sent = 0u64;
    while sent < plan.len {
        let chunk = (plan.len - sent).min(plan.max_chunk) as usize;
        let offset = plan.offset + sent;
        let n = send_chunk(sock, &mut plan.file, offset, chunk)?;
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

#[cfg(all(test, unix))]
mod tests {
    use super::{send_plan, SendPlan};
    use std::fs::File;
    use std::io::Read;
    use std::net::{TcpListener, TcpStream};

    #[test]
    fn send_plan_uses_verified_descriptor_after_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.txt");
        std::fs::write(&path, b"verified").unwrap();
        let file = File::open(&path).unwrap();
        let replacement = dir.path().join("replacement.txt");
        std::fs::write(&replacement, b"attacker").unwrap();
        std::fs::rename(&replacement, &path).unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let mut client = TcpStream::connect(addr).unwrap();
        let (server, _) = listener.accept().unwrap();
        let mut plan = SendPlan {
            file,
            offset: 0,
            len: 8,
            max_chunk: 4,
        };
        send_plan(&server, &mut plan).unwrap();
        let mut received = [0u8; 8];
        client.read_exact(&mut received).unwrap();
        assert_eq!(&received, b"verified");
    }
}
