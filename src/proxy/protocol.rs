use super::*;

pub(super) async fn dispatch(
    mut sender: hyper::client::conn::http1::SendRequest<ReqBody>,
    outgoing: Outgoing<'_>,
    carry: &mut Option<Incoming>,
    replay: Option<Replay>,
    attempt: &mut AttemptTrace,
) -> Attempt {
    let headers_started = Instant::now();
    let mut send_headers = attempt.child("upstream.send_headers", SpanKind::Client);
    let Outgoing {
        method,
        headers,
        proxy,
        ctx,
        path,
        addr,
        group,
    } = outgoing;
    let (incoming, full, file_rx, replay_len) = match replay {
        Some(Replay::Memory(bytes)) => {
            let len = bytes.len() as u64;
            (None, Some(bytes), None, Some(len))
        }
        Some(Replay::Temp { file, len }) => {
            let rx = replay_stream(&file, len, proxy.buffers.temp_file_write_size);
            (None, None, Some(rx), Some(len))
        }
        None => (carry.take(), None, None, None),
    };
    let (left, exact) = match replay_len {
        Some(len) => (len, true),
        None => match &incoming {
            None => (0, true),
            Some(_) => body_budget(headers, ctx.max_body),
        },
    };
    // Длина тела для дефолтного `Content-Length: $proxy_internal_body_length`:
    // сохранённое/заданное тело — всегда (включая 0), потоковое — только если
    // длина известна; chunked-поток кодирует hyper (HTTP/1.1).
    let content_length = match replay_len {
        Some(len) => Some(len),
        None => match &incoming {
            Some(_) => exact.then_some(left),
            // Пустой запрос с явным `Content-Length: 0` сохраняет дефолтный
            // заголовок как nginx; для подавленного тела (`pass_request_body
            // off`) непустой клиентский CL не переносим.
            None => content_length(headers)
                .ok()
                .flatten()
                .filter(|len| *len == 0),
        },
    };
    let req_body = ReqBody {
        inner: incoming,
        full,
        file_rx,
        left,
        exact,
        timeout: proxy.send_timeout,
        sleep: None,
    };
    let mut outgoing = match Request::builder()
        .method(method.clone())
        .uri(path_uri(path))
        .version(if proxy.http_11 {
            Version::HTTP_11
        } else {
            Version::HTTP_10
        })
        .body(req_body)
    {
        Ok(request) => request,
        Err(_) => {
            send_headers.record_error("bad_request");
            send_headers.finish_with("error");
            ProxyStats::add(&proxy.stats.send_failures, 1);
            return Attempt::SendReset;
        }
    };
    *outgoing.headers_mut() = outgoing_headers(headers, proxy, ctx, content_length);
    if let Some(trace_ctx) = attempt.propagation_context() {
        let outgoing_headers = outgoing.headers_mut();
        for (name, value) in [
            ("traceparent", Some(trace_ctx.traceparent())),
            ("tracestate", trace_ctx.tracestate.clone()),
            ("baggage", trace_ctx.baggage.clone()),
        ] {
            if let Some(value) = value {
                if let Ok(value) = HeaderValue::from_str(&value) {
                    outgoing_headers.insert(HeaderName::from_static(name), value);
                }
            }
        }
    }
    let response = sender.send_request(outgoing);
    send_headers.finish();
    let mut response_headers = attempt.child("upstream.response_headers", SpanKind::Client);
    match tokio::time::timeout(proxy.read_timeout, response).await {
        Err(_) => {
            response_headers.record_error("send_timeout");
            response_headers.finish_with("error");
            ProxyStats::add(&proxy.stats.send_timeouts, 1);
            Attempt::SendTimeout
        }
        Ok(Err(err)) => match classify(&err) {
            FailKind::Limit => {
                response_headers.record_error("limit");
                response_headers.finish_with("error");
                Attempt::Limit
            }
            FailKind::Timeout => {
                response_headers.record_error("send_timeout");
                response_headers.finish_with("error");
                ProxyStats::add(&proxy.stats.send_timeouts, 1);
                Attempt::SendTimeout
            }
            FailKind::Reset => {
                if err.is_parse() {
                    response_headers.record_error("invalid_header");
                    response_headers.finish_with("error");
                    ProxyStats::add(&proxy.stats.send_failures, 1);
                    Attempt::SendInvalidHeader
                } else {
                    response_headers.record_error("send_reset");
                    response_headers.finish_with("error");
                    ProxyStats::add(&proxy.stats.send_failures, 1);
                    Attempt::SendReset
                }
            }
        },
        Ok(Ok(response)) => {
            response_headers.finish();
            let headers_micros = ProxyStats::add_duration(
                &proxy.stats.headers_micros_total,
                &proxy.stats.headers_count,
                headers_started,
            );
            crate::metrics::observe_micros(
                crate::metrics::HistogramKind::ProxyHeaders,
                headers_micros,
            );
            ProxyStats::add(&proxy.stats.responses_total, 1);
            attempt.begin_body();
            Attempt::Response(Box::new(Delivered {
                response,
                sender,
                group,
                addr,
                guard: None,
                closer: None,
                trace: None,
            }))
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn finish_response(
    mut delivered: Delivered,
    proxy: &Proxy,
    client_up: Option<hyper::upgrade::OnUpgrade>,
    method: &Method,
    cache_save: bool,
    ctx: &Ctx,
    vars: Option<&RewriteVars>,
    lock: Option<CacheLockGuard>,
) -> Response<RespBody> {
    if delivered.response.status() == StatusCode::SWITCHING_PROTOCOLS {
        if let Some(client_up) = client_up {
            if let Some(mut shut) = delivered.closer.take() {
                shut.armed = false;
            }
            let upstream_up = hyper::upgrade::on(&mut delivered.response);
            let sender = delivered.sender;
            let guard = delivered.guard.take();
            if let Some(trace) = delivered.trace.take() {
                trace.complete("closed");
            }
            tokio::spawn(async move {
                let client = client_up.await;
                let upstream = upstream_up.await;
                drop(sender);
                if let (Ok(client), Ok(upstream)) = (client, upstream) {
                    let mut client = TokioIo::new(client);
                    let mut upstream = TokioIo::new(upstream);
                    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
                }
                drop(guard);
            });
            let mut headers = strip_response(delivered.response.headers(), &proxy.hide, true);
            rewrite_response_headers(&mut headers, proxy, vars);
            let mut out = Response::new(empty_body());
            *out.status_mut() = StatusCode::SWITCHING_PROTOCOLS;
            *out.headers_mut() = headers;
            return out;
        }
    }
    let Delivered {
        response,
        sender,
        group,
        addr,
        guard,
        mut closer,
        trace,
    } = delivered;
    let left = content_length(response.headers()).ok().flatten();
    let mut headers = strip_response(response.headers(), &proxy.hide, false);
    rewrite_response_headers(&mut headers, proxy, vars);
    let status = response.status();
    let recycle = match group {
        Some(group) if can_reuse(&response, proxy, &group) => {
            if let Some(shut) = closer.as_mut() {
                shut.armed = false;
            }
            Some(Recycle {
                sender: Some(sender),
                group,
                key: proxy.pool_key(addr),
            })
        }
        _ => {
            drop(sender);
            None
        }
    };
    let sticky = guard
        .as_ref()
        .and_then(|guard| sticky_cookie(&guard.group, guard.index));
    // Исходные заголовки нужны и после `strip_response`: `X-Accel-Expires`
    // скрыт дефолтным hide-списком, а кэшируемость от него зависит.
    let plan = cache_plan(
        proxy,
        ctx,
        method,
        status,
        &headers,
        response.headers(),
        cache_save,
    );
    let accel_buffering = accel_buffering_override(response.headers(), proxy.ignore_headers);
    let body = UpstreamBody {
        inner: response.into_body(),
        timeout: proxy.read_timeout,
        sleep: None,
        left,
        recycle,
        guard,
        closer,
        trace,
    };
    let body = match plan {
        Some(plan) => StoreBody::new(body, plan, lock).boxed(),
        None => {
            // Ответ не будет сохранён (no_cache, неподходящий статус,
            // uncacheable-заголовки и т.п.): как nginx, освобождаем
            // proxy_cache_lock сразу при обработке заголовков ответа.
            drop(lock);
            body.boxed()
        }
    };
    // `proxy_buffering on`: тело читает фоновая задача в ограниченную память
    // с вытеснением в temp-файл; клиенту оно отдаётся после busy-порога,
    // завершения ответа или заполнения памяти при запрещённых temp-файлах.
    // `X-Accel-Buffering: no|yes` от апстрима (если не игнорируется) меняет
    // режим для этого ответа.
    let body = match accel_buffering {
        Some(flag) if flag != proxy.buffers.buffering => {
            let mut buffers = proxy.buffers.clone();
            buffers.buffering = flag;
            buffer_response(body, &buffers)
        }
        _ => buffer_response(body, &proxy.buffers),
    };
    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    if let Some(cookie) = sticky {
        out.headers_mut().append(header::SET_COOKIE, cookie);
    }
    out
}

pub(super) fn can_reuse(response: &Response<Incoming>, proxy: &Proxy, group: &Group) -> bool {
    proxy.http_11
        && group.pools()
        && response.version() == Version::HTTP_11
        && response.status() != StatusCode::SWITCHING_PROTOCOLS
        && !connection_close(response.headers())
}

pub(super) fn connection_close(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| {
            value
                .split(',')
                .any(|token| token.trim().eq_ignore_ascii_case("close"))
        })
}

pub(super) fn empty_body() -> RespBody {
    http_body_util::Full::new(Bytes::new())
        .map_err(|err| match err {})
        .boxed()
}

pub(super) fn request_is_empty(headers: &HeaderMap) -> bool {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return false;
    }
    matches!(content_length(headers), Ok(None) | Ok(Some(0)))
}

pub(super) fn body_budget(headers: &HeaderMap, max_body: u64) -> (u64, bool) {
    if headers.contains_key(header::TRANSFER_ENCODING) {
        return (max_body, false);
    }
    match content_length(headers) {
        Ok(Some(len)) => (len, true),
        _ => (0, true),
    }
}

pub(super) fn content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?;
    text.parse::<u64>().map(Some).map_err(|_| ())
}

pub(super) fn classify(err: &hyper::Error) -> FailKind {
    let mut source = StdError::source(err);
    while let Some(item) = source {
        if let Some(fail) = item.downcast_ref::<BodyFail>() {
            return fail.0;
        }
        if let Some(io_err) = item.downcast_ref::<io::Error>() {
            if io_err.kind() == ErrorKind::TimedOut {
                return FailKind::Timeout;
            }
        }
        source = item.source();
    }
    if err.is_timeout() {
        FailKind::Timeout
    } else {
        FailKind::Reset
    }
}

pub(super) fn path_uri(path: &str) -> Uri {
    path.parse().unwrap_or_else(|_| Uri::from_static("/"))
}

pub(super) fn upstream_path(
    kind: &LocationKind,
    configured: Option<&str>,
    decoded: &str,
    raw: &str,
    query: Option<&str>,
) -> String {
    let Some(base) = configured else {
        return if raw.is_empty() {
            "/".to_string()
        } else {
            raw.to_string()
        };
    };
    let rest = match kind {
        LocationKind::Exact(_) => "",
        LocationKind::Prefix { path, .. } if path == "/" => decoded,
        LocationKind::Prefix { path, .. } if decoded == path => "",
        LocationKind::Prefix { path, .. } => decoded.strip_prefix(path.as_str()).unwrap_or(""),
        LocationKind::Regex { .. } => "",
    };
    let joined = join_uri(base, rest);
    match query {
        Some(query) if !query.is_empty() && !joined.contains('?') => format!("{joined}?{query}"),
        _ => joined,
    }
}

pub(super) fn join_uri(base: &str, rest: &str) -> String {
    if rest.is_empty() {
        return if base.is_empty() {
            "/".to_string()
        } else {
            base.to_string()
        };
    }
    if base.ends_with('/') && rest.starts_with('/') {
        format!("{}{rest}", base.trim_end_matches('/'))
    } else if !base.ends_with('/') && !rest.starts_with('/') {
        format!("{base}/{rest}")
    } else {
        format!("{base}{rest}")
    }
}

pub(super) fn outgoing_headers(
    client: &HeaderMap,
    proxy: &Proxy,
    ctx: &Ctx,
    content_length: Option<u64>,
) -> HeaderMap {
    // HTTP Host/$proxy_host — логическая цель proxy_pass (или имя upstream-
    // группы), а не выбранный SocketAddr и не TLS-имя. SNI/проверка сертификата
    // считаются отдельно из TlsClientProfile.
    let host = proxy.host_label.clone();
    let mut headers = HeaderMap::new();
    if proxy.pass_request_headers {
        let skip = hop_names(client);
        for (name, value) in client.iter() {
            // Host/Connection/Content-Length/Transfer-Encoding/TE/Keep-Alive/
            // Expect/Upgrade — генерируемые nginx-дефолты, а не копии клиента.
            if skip.contains(name)
                || name == header::TRANSFER_ENCODING
                || name == header::HOST
                || name == header::CONTENT_LENGTH
                || name == header::EXPECT
            {
                continue;
            }
            headers.append(name.clone(), value.clone());
        }
    }
    if proxy.headers_custom {
        for set in &proxy.headers {
            // Нераскрытый шаблон возможен только у внутреннего auth-подзапроса
            // (у него нет vars::Req) — такой заголовок не отправляем.
            if set.template.is_some() {
                continue;
            }
            apply_set(&mut headers, set, &host, client, ctx);
        }
    }
    let configured = |needle: &str| {
        proxy
            .headers
            .iter()
            .any(|set| set.name.eq_ignore_ascii_case(needle))
    };
    // `proxy_set_header Host ""` отменяет дефолтный Host; иначе default
    // `Host: $proxy_host` (как ngx_http_proxy_headers).
    if !configured("host") && !headers.contains_key(header::HOST) {
        if let Ok(value) = HeaderValue::from_str(&host) {
            headers.insert(header::HOST, value);
        }
    }
    // Default `Content-Length: $proxy_internal_body_length`; явный
    // proxy_set_header Content-Length (в том числе пустой) его отменяет.
    if !configured("content-length") {
        if let Some(len) = content_length {
            if let Ok(value) = HeaderValue::from_str(&len.to_string()) {
                headers.insert(header::CONTENT_LENGTH, value);
            }
        }
    }
    let pool = match &proxy.target {
        Target::Group(group) => proxy.http_11 && group.pools(),
        Target::Addr(_) | Target::Host(_) => false,
    };
    if pool {
        if connection_value_is(&headers, "close") {
            headers.remove(header::CONNECTION);
        }
    } else if !headers.contains_key(header::CONNECTION) {
        if let Ok(value) = HeaderValue::from_str("close") {
            headers.insert(header::CONNECTION, value);
        }
    }
    headers
}

pub(super) fn connection_value_is(headers: &HeaderMap, token: &str) -> bool {
    headers
        .get(header::CONNECTION)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|value| value.trim().eq_ignore_ascii_case(token))
}

pub(super) fn apply_set(
    headers: &mut HeaderMap,
    set: &SetHeader,
    host: &str,
    client: &HeaderMap,
    ctx: &Ctx,
) {
    let Ok(name) = HeaderName::from_bytes(set.name.as_bytes()) else {
        return;
    };
    let text = match &set.value {
        HeaderVal::Literal(value) => value.clone(),
        HeaderVal::ProxyHost => host.to_string(),
        HeaderVal::Host => client
            .get(header::HOST)
            .and_then(|value| value.to_str().ok())
            .unwrap_or(host)
            .to_string(),
        HeaderVal::RemoteAddr => ctx.peer.ip().to_string(),
        HeaderVal::Http(header_name) => {
            let Ok(source) = HeaderName::from_bytes(header_name.as_bytes()) else {
                headers.remove(name);
                return;
            };
            match client.get(&source).and_then(|value| value.to_str().ok()) {
                Some(value) => value.to_string(),
                None => {
                    headers.remove(name);
                    return;
                }
            }
        }
        HeaderVal::ForwardedFor => {
            let ip = ctx.peer.ip().to_string();
            match client
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok())
            {
                Some(existing) if !existing.is_empty() => format!("{existing}, {ip}"),
                _ => ip,
            }
        }
    };
    if text.is_empty()
        || text
            .bytes()
            .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        headers.remove(name);
        return;
    }
    if let Ok(value) = HeaderValue::from_str(&text) {
        headers.insert(name, value);
    }
}

pub(super) fn strip_response(headers: &HeaderMap, hide: &[String], upgrade: bool) -> HeaderMap {
    let skip = hop_names(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
        if upgrade && (name == header::UPGRADE || name == header::CONNECTION) {
            out.append(name.clone(), value.clone());
            continue;
        }
        if skip.contains(name) {
            continue;
        }
        if hide
            .iter()
            .any(|item| item.eq_ignore_ascii_case(name.as_str()))
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

pub(super) fn hop_names(headers: &HeaderMap) -> Vec<HeaderName> {
    let mut names = vec![
        header::CONNECTION,
        header::UPGRADE,
        header::TE,
        header::TRAILER,
        header::TRANSFER_ENCODING,
        HeaderName::from_static("keep-alive"),
        HeaderName::from_static("proxy-authenticate"),
        HeaderName::from_static("proxy-authorization"),
        HeaderName::from_static("proxy-connection"),
    ];
    if let Some(value) = headers.get(header::CONNECTION) {
        if let Ok(text) = value.to_str() {
            for token in text.split(',') {
                if let Ok(name) = HeaderName::from_bytes(token.trim().as_bytes()) {
                    names.push(name);
                }
            }
        }
    }
    names
}

pub(super) fn proxy_host(addr: SocketAddr) -> String {
    match addr {
        SocketAddr::V4(addr) => addr.to_string(),
        SocketAddr::V6(addr) => format!("[{}]:{}", addr.ip(), addr.port()),
    }
}

pub(super) struct ReqBody {
    pub(super) inner: Option<Incoming>,
    pub(super) full: Option<Bytes>,
    pub(super) file_rx: Option<tokio::sync::mpsc::Receiver<Result<Bytes, BodyFail>>>,
    pub(super) left: u64,
    pub(super) exact: bool,
    pub(super) timeout: Duration,
    pub(super) sleep: Option<Pin<Box<Sleep>>>,
}

impl Body for ReqBody {
    type Data = Bytes;
    type Error = BodyFail;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if let Some(data) = this.full.take() {
            this.sleep = None;
            if data.is_empty() {
                return Poll::Ready(None);
            }
            if data.len() as u64 > this.left {
                return Poll::Ready(Some(Err(BodyFail(FailKind::Limit))));
            }
            this.left = this.left.saturating_sub(data.len() as u64);
            return Poll::Ready(Some(Ok(Frame::data(data))));
        }
        if this.exact && this.left == 0 {
            return Poll::Ready(None);
        }
        if this.file_rx.is_some() {
            if this.sleep.is_none() {
                this.sleep = Some(Box::pin(sleep(this.timeout)));
            }
            if let Some(sleep) = this.sleep.as_mut() {
                if sleep.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Some(Err(BodyFail(FailKind::Timeout))));
                }
            }
            let Some(rx) = this.file_rx.as_mut() else {
                return Poll::Ready(None);
            };
            return match rx.poll_recv(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(None) => {
                    this.file_rx = None;
                    this.sleep = None;
                    Poll::Ready(None)
                }
                Poll::Ready(Some(Ok(data))) => {
                    this.sleep = None;
                    let len = data.len() as u64;
                    if len > this.left {
                        return Poll::Ready(Some(Err(BodyFail(FailKind::Limit))));
                    }
                    this.left -= len;
                    Poll::Ready(Some(Ok(Frame::data(data))))
                }
                Poll::Ready(Some(Err(error))) => {
                    this.sleep = None;
                    Poll::Ready(Some(Err(error)))
                }
            };
        }
        let Some(inner) = this.inner.as_mut() else {
            return Poll::Ready(None);
        };
        if this.sleep.is_none() {
            this.sleep = Some(Box::pin(sleep(this.timeout)));
        }
        if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Some(Err(BodyFail(FailKind::Timeout))));
            }
        }
        match Pin::new(inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.sleep = None;
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(_))) => {
                this.sleep = None;
                Poll::Ready(Some(Err(BodyFail(FailKind::Reset))))
            }
            Poll::Ready(Some(Ok(frame))) => {
                this.sleep = None;
                if let Some(data) = frame.data_ref() {
                    let len = data.len() as u64;
                    if len > this.left {
                        return Poll::Ready(Some(Err(BodyFail(FailKind::Limit))));
                    }
                    this.left -= len;
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        if self.exact && self.left == 0 {
            return true;
        }
        self.full.is_none() && self.file_rx.is_none() && self.inner.is_none()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        let mut hint = hyper::body::SizeHint::new();
        if let Some(full) = &self.full {
            hint.set_exact(full.len() as u64);
            return hint;
        }
        if self.exact {
            hint.set_exact(self.left);
        } else {
            hint.set_upper(self.left);
        }
        hint
    }
}

pub(super) struct Recycle {
    pub(super) sender: Option<hyper::client::conn::http1::SendRequest<ReqBody>>,
    pub(super) group: Arc<Group>,
    pub(super) key: PoolKey,
}

pub(super) struct UpstreamBody {
    pub(super) inner: Incoming,
    pub(super) timeout: Duration,
    pub(super) sleep: Option<Pin<Box<Sleep>>>,
    pub(super) left: Option<u64>,
    pub(super) recycle: Option<Recycle>,
    pub(super) guard: Option<ConnGuard>,
    pub(super) closer: Option<Shut>,
    pub(super) trace: Option<AttemptTrace>,
}

impl Drop for UpstreamBody {
    fn drop(&mut self) {
        // Тело без единого кадра (Content-Length: 0, HEAD, 204, 304) hyper не
        // опрашивает: poll_frame не вызывается и release() не срабатывает.
        // Если тело уже полностью прочитано, соединение чистое — в пул.
        if self.recycle.is_some() && self.inner.is_end_stream() {
            self.release();
        }
        self.guard.take();
        self.closer.take();
        if let Some(trace) = self.trace.take() {
            trace.aborted(Some("closed"));
        }
    }
}

impl UpstreamBody {
    pub(super) fn release(&mut self) {
        let mut reused = false;
        if let Some(mut recycle) = self.recycle.take() {
            if let Some(sender) = recycle.sender.take() {
                reused = recycle.group.release(recycle.key, sender);
            }
        }
        if let Some(trace) = self.trace.take() {
            trace.complete(if reused { "reused" } else { "closed" });
        }
    }
}

impl Body for UpstreamBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.sleep.is_none() {
            this.sleep = Some(Box::pin(sleep(this.timeout)));
        }
        if let Some(sleep) = this.sleep.as_mut() {
            if sleep.as_mut().poll(cx).is_ready() {
                if let Some(trace) = this.trace.take() {
                    trace.error("timeout", Some("error"));
                }
                return Poll::Ready(Some(Err(io::Error::new(ErrorKind::TimedOut, "таймаут"))));
            }
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                this.sleep = None;
                this.release();
                Poll::Ready(None)
            }
            Poll::Ready(Some(Ok(frame))) => {
                this.sleep = None;
                if let Some(data) = frame.data_ref() {
                    if let Some(trace) = this.trace.as_mut() {
                        trace.add_body_bytes(data.len() as u64);
                    }
                    if let Some(left) = this.left.as_mut() {
                        *left = left.saturating_sub(data.len() as u64);
                        if *left == 0 {
                            this.release();
                        }
                    }
                } else if frame.is_trailers() {
                    // Сервер hyper после кадра трейлеров очищает тело и больше его
                    // не опрашивает (не ждёт None), поэтому возвращаем соединение
                    // в пул здесь. Трейлеры по HTTP завершают сообщение.
                    this.release();
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(err))) => {
                this.sleep = None;
                let kind = if matches!(classify(&err), FailKind::Timeout) {
                    "timeout"
                } else {
                    "upstream_reset"
                };
                if let Some(trace) = this.trace.take() {
                    trace.error(kind, Some("error"));
                }
                Poll::Ready(Some(Err(io::Error::other(err))))
            }
        }
    }
}

pub(super) async fn read_capped(
    mut incoming: Incoming,
    max: u64,
    limit: Duration,
) -> Result<Bytes, FailKind> {
    let read = async {
        let mut buf = Vec::new();
        while let Some(next) = incoming.frame().await {
            let frame = next.map_err(|_| FailKind::Reset)?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            let next_len = buf.len() as u64 + data.len() as u64;
            if next_len > max {
                return Err(FailKind::Limit);
            }
            buf.extend_from_slice(&data);
        }
        Ok(Bytes::from(buf))
    };
    match tokio::time::timeout(limit, read).await {
        Ok(result) => result,
        Err(_) => Err(FailKind::Timeout),
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn finish_slice(
    delivered: Delivered,
    proxy: &Proxy,
    ctx: &Ctx,
    path: String,
    client_headers: HeaderMap,
    last_attempt: u64,
    vars: Option<&RewriteVars>,
    method: &Method,
) -> Response<RespBody> {
    if delivered.response.status() != StatusCode::PARTIAL_CONTENT {
        return finish_response(delivered, proxy, None, &Method::GET, true, ctx, vars, None).await;
    }
    let span = content_span(delivered.response.headers());
    let Some((start, end, total)) = span else {
        return finish_response(delivered, proxy, None, &Method::GET, true, ctx, vars, None).await;
    };
    if start != 0 {
        return finish_response(delivered, proxy, None, &Method::GET, true, ctx, vars, None).await;
    }
    let addr = delivered.addr;
    let mut headers = strip_response(delivered.response.headers(), &proxy.hide, false);
    rewrite_response_headers(&mut headers, proxy, vars);
    let headers = rewrite_slice_headers(headers, total);
    let body = take_body(delivered, proxy);
    let next = end.saturating_add(1);
    let response_body = if next >= total {
        body.boxed()
    } else {
        SliceBody {
            current: body,
            cont: Some(SliceCont {
                headers: client_headers,
                proxy: proxy.clone(),
                ctx: ctx.clone(),
                path,
                addr,
                slice: ctx.slice,
                next,
                total,
                next_attempt: last_attempt.saturating_add(1),
                method: method.clone(),
            }),
            pending: None,
        }
        .boxed()
    };
    let mut out = Response::new(response_body);
    *out.status_mut() = StatusCode::OK;
    *out.headers_mut() = headers;
    out
}

pub(super) fn rewrite_slice_headers(mut headers: HeaderMap, total: u64) -> HeaderMap {
    headers.remove(header::CONTENT_RANGE);
    headers.remove(header::CONTENT_LENGTH);
    if let Ok(value) = HeaderValue::from_str(&total.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    headers
}

pub(super) fn content_span(headers: &HeaderMap) -> Option<(u64, u64, u64)> {
    let text = headers.get(header::CONTENT_RANGE)?.to_str().ok()?.trim();
    let rest = text.strip_prefix("bytes ")?;
    let (span, total) = rest.split_once('/')?;
    if total == "*" {
        return None;
    }
    let (start, end) = span.split_once('-')?;
    let start = start.parse().ok()?;
    let end = end.parse().ok()?;
    let total = total.parse().ok()?;
    if end < start || total == 0 || end >= total {
        return None;
    }
    Some((start, end, total))
}

pub(super) fn take_body(delivered: Delivered, proxy: &Proxy) -> UpstreamBody {
    let Delivered {
        response,
        sender,
        group,
        addr,
        guard,
        mut closer,
        trace,
    } = delivered;
    let left = content_length(response.headers()).ok().flatten();
    let recycle = match group {
        Some(group) if can_reuse(&response, proxy, &group) => {
            if let Some(shut) = closer.as_mut() {
                shut.armed = false;
            }
            Some(Recycle {
                sender: Some(sender),
                group,
                key: proxy.pool_key(addr),
            })
        }
        _ => {
            drop(sender);
            None
        }
    };
    UpstreamBody {
        inner: response.into_body(),
        timeout: proxy.read_timeout,
        sleep: None,
        left,
        recycle,
        guard,
        closer,
        trace,
    }
}

#[derive(Clone)]
pub(super) struct SliceCont {
    pub(super) headers: HeaderMap,
    pub(super) proxy: Proxy,
    pub(super) ctx: Ctx,
    pub(super) path: String,
    pub(super) addr: SocketAddr,
    pub(super) slice: u64,
    pub(super) next: u64,
    pub(super) total: u64,
    pub(super) next_attempt: u64,
    /// Метод продолжений среза: `proxy_method`, если задан, иначе GET.
    pub(super) method: Method,
}

pub(super) type SliceFetch =
    Pin<Box<dyn Future<Output = io::Result<(UpstreamBody, u64, u64)>> + Send + Sync>>;

pub(super) struct SliceBody {
    pub(super) current: UpstreamBody,
    pub(super) cont: Option<SliceCont>,
    pub(super) pending: Option<SliceFetch>,
}

impl Body for SliceBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        loop {
            if this.pending.is_some() {
                let pending = this.pending.as_mut().unwrap();
                match pending.as_mut().poll(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(err)) => {
                        this.pending = None;
                        this.cont = None;
                        return Poll::Ready(Some(Err(err)));
                    }
                    Poll::Ready(Ok((body, next, next_attempt))) => {
                        this.pending = None;
                        this.current = body;
                        if let Some(cont) = this.cont.as_mut() {
                            cont.next = next;
                            cont.next_attempt = next_attempt;
                        }
                    }
                }
            }
            match Pin::new(&mut this.current).poll_frame(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Some(item)) => return Poll::Ready(Some(item)),
                Poll::Ready(None) => {
                    let Some(cont) = this.cont.clone() else {
                        return Poll::Ready(None);
                    };
                    if cont.next >= cont.total || cont.slice == 0 {
                        this.cont = None;
                        return Poll::Ready(None);
                    }
                    this.pending = Some(Box::pin(pull_range(cont)));
                }
            }
        }
    }
}

pub(super) async fn pull_range(cont: SliceCont) -> io::Result<(UpstreamBody, u64, u64)> {
    let end = cont
        .next
        .saturating_add(cont.slice)
        .saturating_sub(1)
        .min(cont.total.saturating_sub(1));
    let mut headers = cont.headers.clone();
    let value = HeaderValue::from_str(&format!("bytes={}-{end}", cont.next))
        .map_err(|_| io::Error::other("срез"))?;
    headers.insert(header::RANGE, value);
    let choice = Choice::Single(cont.addr);
    let mut carry = None;
    match send_once(
        Once {
            method: &cont.method,
            headers: &headers,
            path: &cont.path,
            choice: &choice,
            attempt: cont.next_attempt,
        },
        &mut carry,
        None,
        &cont.proxy,
        &cont.ctx,
    )
    .await
    {
        Attempt::Response(delivered) => {
            let delivered = *delivered;
            let status = delivered.response.status();
            if status != StatusCode::PARTIAL_CONTENT && status != StatusCode::OK {
                return Err(io::Error::other("срез"));
            }
            let next = if status == StatusCode::OK {
                cont.total
            } else {
                end.saturating_add(1)
            };
            Ok((
                take_body(delivered, &cont.proxy),
                next,
                cont.next_attempt.saturating_add(1),
            ))
        }
        Attempt::ConnectTimeout | Attempt::SendTimeout => {
            Err(io::Error::new(ErrorKind::TimedOut, "таймаут"))
        }
        Attempt::Limit => Err(io::Error::other("тело больше лимита")),
        Attempt::ConnectReset | Attempt::SendReset | Attempt::SendInvalidHeader => {
            Err(io::Error::other("срез"))
        }
    }
}
