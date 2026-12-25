use super::*;

pub(super) struct LimitedIo<S> {
    pub(super) inner: S,
    pub(super) header_timeout: Duration,
    pub(super) body_timeout: Duration,
    pub(super) write_timeout: Duration,
    pub(super) header_limit: usize,
    pub(super) headers_seen: usize,
    pub(super) headers_done: bool,
    pub(super) tail: [u8; 3],
    pub(super) tail_len: usize,
    pub(super) read_deadline: Option<tokio::time::Instant>,
    pub(super) read_sleep: Option<Pin<Box<Sleep>>>,
    pub(super) write_deadline: Option<tokio::time::Instant>,
    pub(super) write_sleep: Option<Pin<Box<Sleep>>>,
    pub(super) pace: Arc<Pace>,
    pub(super) seen_epoch: u64,
    pub(super) idle_phase: bool,
    pub(super) scan_headers: bool,
    /// Сырой блок заголовков HTTP/1, пока не встречен `\r\n\r\n`.
    pub(super) head: Vec<u8>,
}

impl<S> LimitedIo<S> {
    pub(super) fn new(
        inner: S,
        header_timeout: Duration,
        body_timeout: Duration,
        write_timeout: Duration,
        header_limit: usize,
        pace: Arc<Pace>,
        scan_headers: bool,
    ) -> Self {
        Self {
            inner,
            header_timeout,
            body_timeout,
            write_timeout,
            header_limit,
            headers_seen: 0,
            headers_done: false,
            tail: [0; 3],
            tail_len: 0,
            read_deadline: None,
            read_sleep: None,
            write_deadline: None,
            write_sleep: None,
            pace,
            seen_epoch: 0,
            idle_phase: false,
            scan_headers,
            head: Vec::new(),
        }
    }

    pub(super) fn sync_epoch(&mut self) {
        let epoch = self.pace.epoch.load(Ordering::Relaxed);
        if epoch != self.seen_epoch {
            self.seen_epoch = epoch;
            self.headers_done = false;
            self.headers_seen = 0;
            self.tail_len = 0;
            self.head.clear();
            self.read_deadline = None;
            self.read_sleep = None;
            self.idle_phase = true;
        }
    }

    pub(super) fn begin_read(&mut self) {
        if self.read_deadline.is_none() {
            let pause = if self.idle_phase {
                let ms = self.pace.idle_ms.load(Ordering::Relaxed);
                Duration::from_millis(ms.max(1))
            } else if self.headers_done {
                self.body_timeout
            } else {
                self.header_timeout
            };
            self.read_deadline = Some(tokio::time::Instant::now() + pause);
        }
    }

    pub(super) fn begin_write(&mut self) {
        if self.write_deadline.is_none() {
            self.write_deadline = Some(tokio::time::Instant::now() + self.write_timeout);
        }
    }

    /// Таймер создаётся только при реальном ожидании: успешные записи и чтения
    /// не трогают timer wheel и не выделяют Sleep на каждый chunk.
    pub(super) fn poll_read_timer(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.read_deadline.expect("дедлайн чтения установлен");
        if self.read_sleep.is_none() {
            self.read_sleep = Some(Box::pin(sleep_until(deadline)));
        }
        self.read_sleep
            .as_mut()
            .expect("Sleep создан выше")
            .as_mut()
            .poll(cx)
    }

    pub(super) fn poll_write_timer(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let deadline = self.write_deadline.expect("дедлайн записи установлен");
        if self.write_sleep.is_none() {
            self.write_sleep = Some(Box::pin(sleep_until(deadline)));
        }
        self.write_sleep
            .as_mut()
            .expect("Sleep создан выше")
            .as_mut()
            .poll(cx)
    }

    pub(super) fn finish_write(&mut self) {
        self.write_deadline = None;
        self.write_sleep = None;
    }

    pub(super) fn observe_headers(&mut self, new_bytes: &[u8]) -> bool {
        self.head.extend_from_slice(new_bytes);
        if let Some(at) = header_end_at(self.tail, self.tail_len, new_bytes) {
            let new_header = (at + 4).saturating_sub(self.tail_len);
            self.headers_seen += new_header;
            self.headers_done = true;
            self.tail_len = 0;
            if request_head_rejected(&self.head) {
                self.head.clear();
                return true;
            }
            self.head.clear();
        } else {
            self.headers_seen += new_bytes.len();
            let mut kept = [0u8; 3];
            let mut len = 0usize;
            for byte in self.tail[..self.tail_len].iter().chain(new_bytes.iter()) {
                if len < 3 {
                    kept[len] = *byte;
                    len += 1;
                } else {
                    kept[0] = kept[1];
                    kept[1] = kept[2];
                    kept[2] = *byte;
                }
            }
            self.tail[..len].copy_from_slice(&kept[..len]);
            self.tail_len = len;
        }
        self.headers_seen > self.header_limit
    }
}

/// Ищет `\r\n\r\n` на стыке хвоста прошлого чтения и новых байт.
/// Возвращает индекс начала маркера в склейке `tail + new_bytes`.
fn header_end_at(tail: [u8; 3], tail_len: usize, new_bytes: &[u8]) -> Option<usize> {
    let mut window = [0u8; 4];
    let mut filled = 0usize;
    let mut seen = 0usize;
    for byte in tail[..tail_len].iter().chain(new_bytes.iter()) {
        if filled < 4 {
            window[filled] = *byte;
            filled += 1;
        } else {
            window[0] = window[1];
            window[1] = window[2];
            window[2] = window[3];
            window[3] = *byte;
        }
        seen += 1;
        if filled == 4 && window == *b"\r\n\r\n" {
            return Some(seen - 4);
        }
    }
    None
}

/// HTTP/1 с двумя `Host`, двумя `Content-Length` или с `Content-Length`
/// вместе с `Transfer-Encoding` hyper сейчас принимает. Такой запрос
/// закрывается до разбора, как у nginx.
fn request_head_rejected(head: &[u8]) -> bool {
    let Ok(text) = std::str::from_utf8(head) else {
        return false;
    };
    let mut lines = text.split("\r\n");
    let _ = lines.next();
    let mut hosts = 0u8;
    let mut lengths = 0u8;
    let mut encodings = 0u8;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return true;
        }
        let Some((name, _)) = line.split_once(':') else {
            return true;
        };
        let name = name.trim();
        if name.eq_ignore_ascii_case("host") {
            hosts = hosts.saturating_add(1);
        } else if name.eq_ignore_ascii_case("content-length") {
            lengths = lengths.saturating_add(1);
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            encodings = encodings.saturating_add(1);
        }
    }
    hosts > 1 || lengths > 1 || (lengths > 0 && encodings > 0)
}

impl<S> AsyncRead for LimitedIo<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.sync_epoch();
        this.begin_read();
        let deadline = this.read_deadline.expect("дедлайн чтения установлен");
        if tokio::time::Instant::now() >= deadline {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут чтения")));
        }
        let before = buf.filled().len();
        match Pin::new(&mut this.inner).poll_read(cx, buf) {
            Poll::Pending => {
                if this.poll_read_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут чтения")));
                }
                Poll::Pending
            }
            Poll::Ready(Err(err)) => {
                this.read_deadline = None;
                this.read_sleep = None;
                Poll::Ready(Err(err))
            }
            Poll::Ready(Ok(())) => {
                this.read_deadline = None;
                this.read_sleep = None;
                if this.idle_phase && buf.filled().len() > before {
                    this.idle_phase = false;
                }
                if this.scan_headers && !this.headers_done {
                    if this.observe_headers(&buf.filled()[before..]) {
                        buf.set_filled(before);
                        return Poll::Ready(Err(io::Error::new(
                            ErrorKind::InvalidData,
                            "заголовок отвергнут",
                        )));
                    }
                }
                Poll::Ready(Ok(()))
            }
        }
    }
}

impl<S> AsyncWrite for LimitedIo<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(n)) if n > 0 => {
                this.finish_write();
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_write_vectored(cx, bufs) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(n)) if n > 0 => {
                this.finish_write();
                Poll::Ready(Ok(n))
            }
            other => other,
        }
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                this.finish_write();
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.begin_write();
        if tokio::time::Instant::now() >= this.write_deadline.expect("дедлайн записи установлен")
        {
            return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
        }
        match Pin::new(&mut this.inner).poll_shutdown(cx) {
            Poll::Pending => {
                if this.poll_write_timer(cx).is_ready() {
                    return Poll::Ready(Err(io::Error::new(ErrorKind::TimedOut, "таймаут записи")));
                }
                Poll::Pending
            }
            Poll::Ready(Ok(())) => {
                this.finish_write();
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}
