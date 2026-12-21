use super::*;

pub(super) fn access_path(path: &str) -> &str {
    if path.starts_with(ACME_PATH_PREFIX) {
        ACME_PATH_PREFIX
    } else {
        path
    }
}

pub(super) const ACME_PATH_PREFIX: &str = "/.well-known/acme-challenge/";

/// Итог передачи тела ответа для access-лога.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AccessOutcome {
    /// Транспорт получил конец тела: `Ready(None)`, trailers, `is_end_stream()`
    /// после кадра (H1/H2) или успешный FIN после EOF (H3).
    Complete,
    /// Тело выбросили до конца: клиент оборвал соединение/поток или запрос отменили.
    Aborted,
    /// Тело вернуло ошибку.
    Error,
}

impl AccessOutcome {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Aborted => "aborted",
            Self::Error => "error",
        }
    }
}

/// Чистая бухгалтерия тела: сколько data-байт отдано транспорту и чем всё кончилось.
#[derive(Debug, Default, PartialEq, Eq)]
pub(super) struct AccessStats {
    pub(super) bytes_sent: u64,
    pub(super) outcome: Option<AccessOutcome>,
}

impl AccessStats {
    /// Учитывает только `Frame::data_ref`: trailers и пустые кадры байт не добавляют.
    pub(super) fn add_frame(&mut self, frame: &Frame<Bytes>) {
        if let Some(data) = frame.data_ref() {
            self.bytes_sent = self.bytes_sent.saturating_add(data.len() as u64);
        }
    }

    /// Переводит статистику в итог ровно один раз; `false` — итог уже был.
    pub(super) fn finish(&mut self, outcome: AccessOutcome) -> bool {
        if self.outcome.is_some() {
            return false;
        }
        self.outcome = Some(outcome);
        true
    }
}

/// Путь для access-лога без лишней копии: обычный путь уже принадлежит `handle`,
/// а ACME-токен схлопывается в статический префикс.
pub(super) enum AccessPath {
    Owned(String),
    Acme,
}

impl AccessPath {
    pub(super) fn new(path: String) -> Self {
        if path.starts_with(ACME_PATH_PREFIX) {
            Self::Acme
        } else {
            Self::Owned(path)
        }
    }

    pub(super) fn as_str(&self) -> &str {
        match self {
            Self::Owned(path) => path,
            Self::Acme => ACME_PATH_PREFIX,
        }
    }
}

/// Входящий W3C-родитель. Заголовок не читается и не разбирается при
/// выключенной трассировке; несколько `traceparent` по W3C невалидны.
pub(super) fn incoming_parent(headers: &HeaderMap) -> Option<trace::TraceContext> {
    if !trace::enabled() {
        return None;
    }
    parse_incoming_parent(headers)
}

pub(super) fn parse_incoming_parent(headers: &HeaderMap) -> Option<trace::TraceContext> {
    let mut values = headers.get_all("traceparent").iter();
    let value = values.next()?.to_str().ok()?;
    if values.next().is_some() {
        return None;
    }
    let (trace_id, parent_span_id, flags) = trace::parse_traceparent(value)?;
    trace::TraceContext::from_remote(trace_id, parent_span_id, flags)
}

/// Собрать несколько одноимённых заголовков (списочное поле) через запятую,
/// не копируя больше `limit` байт. Не-ASCII/невалидный заголовок => `None`.
pub(super) fn combined_text_header(
    headers: &HeaderMap,
    name: &str,
    limit: usize,
) -> Option<String> {
    let mut out = String::new();
    for value in headers.get_all(name) {
        if value.len() > limit {
            return None;
        }
        let text = value.to_str().ok()?;
        let extra = text.len() + usize::from(!out.is_empty());
        if out.len() + extra > limit {
            return None;
        }
        if !out.is_empty() {
            out.push(',');
        }
        out.push_str(text);
    }
    (!out.is_empty()).then_some(out)
}

/// Входящие W3C `tracestate`/`baggage`. Читаются только вместе с валидным
/// `traceparent` при включённой трассировке; заголовки ограничиваются по
/// длине до валидации/копирования. Невалидный заголовок игнорируется целиком.
pub(super) fn incoming_state(headers: &HeaderMap) -> trace::RemoteState {
    const MAX_TRACESTATE_HEADER: usize = 512;
    const MAX_BAGGAGE_HEADER: usize = 4096;
    let tracestate = combined_text_header(headers, "tracestate", MAX_TRACESTATE_HEADER);
    let baggage = combined_text_header(headers, "baggage", MAX_BAGGAGE_HEADER);
    trace::RemoteState::new(tracestate.as_deref(), baggage.as_deref())
}

pub(super) fn protocol_version(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2",
        Version::HTTP_3 => "3",
        _ => "unknown",
    }
}

/// Host из заголовка попадает в атрибут только в безопасном для имени хоста
/// виде; произвольные значения и порт туда не проходят.
pub(super) fn safe_server_name(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_' | b':'))
}

pub(super) fn choose_http_parent(
    incoming: Option<trace::TraceContext>,
    tls_parent: Option<trace::TraceContext>,
) -> Option<trace::TraceContext> {
    if let Some(parent) = incoming {
        return Some(parent);
    }
    tls_parent.filter(|parent| parent.trace_id != [0; 16])
}

pub(super) fn http_root_parent(
    headers: &HeaderMap,
    tls_parent: Option<trace::TraceContext>,
) -> (Option<trace::TraceContext>, trace::RemoteState) {
    if let Some(parent) = incoming_parent(headers) {
        // tracestate/baggage разбираем только при валидном traceparent и только
        // при включённой трассировке (incoming_parent уже проверил enabled()).
        return (Some(parent), incoming_state(headers));
    }
    (
        choose_http_parent(None, tls_parent),
        trace::RemoteState::default(),
    )
}

/// Root HTTP-запроса: создаётся до любого route/static/ACME-кода и живёт в
/// `AccessFields` до фактического завершения тела. При выключенной трассировке
/// возвращается no-op Span.
pub(super) fn start_http_root<B>(
    request: &Request<B>,
    request_id: u64,
    peer: SocketAddr,
    https: bool,
    protocol: &'static str,
    tls_parent: Option<trace::TraceContext>,
) -> trace::Span {
    let (parent, remote) = http_root_parent(request.headers(), tls_parent);
    let mut root = trace::start_root_with_remote("http.request", request_id, parent, remote);
    if !root.is_recording() {
        return root;
    }
    root.set_str("http.request.method", request.method().as_str().to_string());
    root.set_str("url.path", access_path(request.uri().path()).to_string());
    root.set_str("url.scheme", if https { "https" } else { "http" });
    root.set_str("network.protocol.version", protocol);
    root.set_str("client.address", peer.ip().to_string());
    if let Some(host) = host_name(request.headers()) {
        if safe_server_name(&host) {
            root.set_str("server.address", host);
        }
    }
    root
}

/// `Span` не `Clone`, а `http::Extensions` требует `Clone + Send + Sync`.
/// Слот делит владение одного `static.stream` между `file_response` и
/// `AccessBody`; `take` забирает его ровно один раз.
#[derive(Clone)]
pub(super) struct StaticStreamSlot(Arc<Mutex<Option<trace::Span>>>);

impl StaticStreamSlot {
    pub(super) fn new(span: trace::Span) -> Self {
        Self(Arc::new(Mutex::new(Some(span))))
    }

    pub(super) fn take(&self) -> Option<trace::Span> {
        self.0
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
    }
}

pub(super) fn take_static_stream(response: &mut Response<RespBody>) -> Option<trace::Span> {
    response
        .extensions_mut()
        .remove::<StaticStreamSlot>()
        .and_then(|slot| slot.take())
}

pub(super) struct AccessFields {
    pub(super) request_id: u64,
    pub(super) peer: SocketAddr,
    pub(super) method: Method,
    pub(super) path: AccessPath,
    pub(super) status: u16,
    pub(super) started: Instant,
    /// Owned OTel snapshot, подготовленный на заголовках, если sampling=true.
    /// Фактическая длина тела/время завершения заполняются в `AccessBody::finish`.
    pub(super) span: Option<otel::SpanRecord>,
    /// Корневой спан HTTP-запроса; завершается вместе с телом.
    pub(super) trace_root: Option<trace::Span>,
    /// `static.stream`, если ответ отдаёт статический файл. Фактические байты
    /// и исход становятся известны только в `AccessBody::finish`.
    pub(super) static_stream: Option<trace::Span>,
    /// nginx-style `access_log` приёмники выбранного location/server/http.
    pub(super) access_logs: Vec<Arc<AccessLogSink>>,
    /// Снимок запроса для отрисовки формата; `Some` только если есть sink.
    pub(super) log: Option<vars::LogSnapshot>,
}

/// Кто определяет конец тела. hyper (H1/H2) после последнего data-кадра может
/// выбросить тело, не дождавшись `Ready(None)`, а `write_h3` сам тянет кадры до
/// EOF и шлёт FIN, поэтому для H3 complete фиксируется только явно после FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum AccessMode {
    Hyper,
    H3,
}

/// Обёртка тела, которая пишет access-лог после фактической передачи тела
/// транспорту: hyper для H1/H2 или `write_h3` для HTTP/3.
///
/// Это единственная дополнительная обёртка `BoxBody` на ответ: в `poll_frame`
/// только длина data-кадра и проверка конца потока, без аллокаций на кадр.
pub(super) struct AccessBody {
    pub(super) inner: RespBody,
    pub(super) fields: Option<AccessFields>,
    pub(super) stats: AccessStats,
    /// Ожидаемый объём тела: Content-Length или точный size_hint. По нему hyper
    /// заканчивает ответ, не обязательно дожидаясь Ready(None): h1 выбрасывает
    /// тело, как только записаны все обещанные байты.
    pub(super) expected_len: Option<u64>,
    /// hyper может не опрашивать тело, которого нет (HEAD, 204/304, Content-Length: 0,
    /// `is_end_stream` уже на заголовках), и просто выбросить его после заголовков.
    /// Такой Drop — нормальное завершение, а не обрыв.
    pub(super) drop_is_complete: bool,
    pub(super) mode: AccessMode,
}

/// Общая для H1/H2/H3 сборка `AccessBody`: одни и те же счётчики, исходы и поля.
pub(super) fn access_body(
    response: Response<RespBody>,
    fields: AccessFields,
    mode: AccessMode,
) -> Response<AccessBody> {
    let declared_len = content_length(response.headers()).ok().flatten();
    let expected_len = declared_len.or_else(|| response.body().size_hint().exact());
    let drop_is_complete = fields.method == Method::HEAD
        || (fields.method == Method::CONNECT && response.status().is_success())
        || response.status().is_informational()
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
        || declared_len == Some(0)
        || response.body().is_end_stream();
    let (parts, body) = response.into_parts();
    let body = AccessBody {
        inner: body,
        fields: Some(fields),
        stats: AccessStats::default(),
        expected_len,
        drop_is_complete,
        mode,
    };
    Response::from_parts(parts, body)
}

/// H1/H2: `RespBody` — это `BoxBody`, поэтому AccessBody прячется в него.
pub(super) fn access_logged(
    response: Response<RespBody>,
    fields: AccessFields,
) -> Response<RespBody> {
    let (parts, body) = access_body(response, fields, AccessMode::Hyper).into_parts();
    Response::from_parts(parts, body.boxed())
}

impl AccessBody {
    /// Все обещанные байты уже отданы hyper (h1 после этого тело не опрашивает).
    pub(super) fn handed_all(&self) -> bool {
        self.expected_len == Some(self.stats.bytes_sent)
    }

    pub(super) fn finish(&mut self, outcome: AccessOutcome) {
        if !self.stats.finish(outcome) {
            return;
        }
        let Some(mut fields) = self.fields.take() else {
            return;
        };
        let elapsed = fields.started.elapsed();
        let duration_ms = u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX);
        crate::metrics::observe_http_response(fields.status, duration_ms);
        let (trace_id, span_id) = fields
            .trace_root
            .as_ref()
            .map(|root| root.context())
            .filter(|context| context.is_valid())
            .map(|context| (context.trace_id_hex(), context.span_id_hex()))
            .unwrap_or_default();
        tracing::info!(
            target: "access",
            request_id = fields.request_id,
            peer = %fields.peer,
            method = %fields.method,
            path = fields.path.as_str(),
            status = fields.status,
            bytes_sent = self.stats.bytes_sent,
            duration_ms,
            outcome = outcome.as_str(),
            trace_id = %trace_id,
            span_id = %span_id,
            "доступ"
        );
        if let Some(mut span) = fields.span.take() {
            span.set_int(
                "http.response_content_length",
                i64::try_from(self.stats.bytes_sent).unwrap_or(i64::MAX),
            );
            span.end_unix_nanos = otel::span::now_unix_nanos();
            otel::span::finish(span);
        }
        if let Some(mut stream) = fields.static_stream.take() {
            if stream.is_recording() {
                stream.set_i64(
                    "bytes_sent",
                    i64::try_from(self.stats.bytes_sent).unwrap_or(i64::MAX),
                );
            }
            stream.finish_with(outcome.as_str());
        }
        if let Some(mut root) = fields.trace_root.take() {
            if root.is_recording() {
                root.set_i64("http.response.status_code", i64::from(fields.status));
                root.set_i64(
                    "bytes_sent",
                    i64::try_from(self.stats.bytes_sent).unwrap_or(i64::MAX),
                );
            }
            root.finish_with(outcome.as_str());
        }
        // nginx-style access_log пишется по тому же итогу тела (complete /
        // aborted / error), что и внутреннее tracing-событие `access`.
        if let Some(log) = fields.log.take() {
            if !fields.access_logs.is_empty() {
                let header_bytes =
                    response_header_bytes(&log.parts.protocol, fields.status, &log.sent_headers);
                let access = vars::AccessValues {
                    status: fields.status,
                    request_time: elapsed,
                    body_bytes_sent: self.stats.bytes_sent,
                    bytes_sent: self.stats.bytes_sent.saturating_add(header_bytes),
                    sent_headers: log.sent_headers.clone(),
                };
                for sink in &fields.access_logs {
                    sink.write(&log, &access);
                }
            }
        }
    }
}

impl Body for AccessBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.stats.outcome.is_some() {
            return Pin::new(&mut this.inner).poll_frame(cx);
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
                // H3 фиксирует complete явно после успешного stream.finish().
                if this.mode == AccessMode::Hyper {
                    this.finish(AccessOutcome::Complete);
                }
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.finish(AccessOutcome::Error);
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(Some(Ok(frame))) => {
                this.stats.add_frame(&frame);
                // trailers завершают тело. После последнего data-кадра hyper
                // может не звать poll_frame до None, а по is_end_stream сразу
                // выбросить тело: фиксируем complete здесь.
                if this.mode == AccessMode::Hyper
                    && (frame.is_trailers() || this.inner.is_end_stream() || this.handed_all())
                {
                    this.finish(AccessOutcome::Complete);
                }
                Poll::Ready(Some(Ok(frame)))
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.inner.size_hint()
    }
}

impl Drop for AccessBody {
    fn drop(&mut self) {
        if self.stats.outcome.is_some() {
            return;
        }
        let outcome = if self.mode == AccessMode::Hyper
            && (self.drop_is_complete || self.inner.is_end_stream() || self.handed_all())
        {
            AccessOutcome::Complete
        } else {
            AccessOutcome::Aborted
        };
        self.finish(outcome);
    }
}

pub(super) struct Noted<'a> {
    pub(super) sites: &'a [Site],
    pub(super) http_vars: &'a HttpVars,
    pub(super) headers: &'a HeaderMap,
    pub(super) peer: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) request_id: u64,
    pub(super) version: Version,
    pub(super) https: bool,
    pub(super) method: &'a Method,
    pub(super) path: &'a str,
    pub(super) status: u16,
    pub(super) sent_headers: &'a HeaderMap,
    pub(super) started: Instant,
}

pub(super) fn location_name(kind: &LocationKind) -> String {
    match kind {
        LocationKind::Exact(path) | LocationKind::Prefix { path, .. } => path.clone(),
        LocationKind::Regex { compiled, .. } => compiled.as_str().to_string(),
    }
}

pub(super) fn http_flavor(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "0.9",
        Version::HTTP_10 => "1.0",
        Version::HTTP_11 => "1.1",
        Version::HTTP_2 => "2.0",
        Version::HTTP_3 => "3.0",
        _ => "unknown",
    }
}

/// Готовит owned OTel snapshot в лог-фазе по итоговому location. Только при
/// зафиксированном sampling=true; иначе ничего не выделяется.
pub(super) fn note_span(
    note: Noted<'_>,
    state: Option<&otel::context::RequestState>,
) -> Option<otel::SpanRecord> {
    let Noted {
        sites,
        http_vars,
        headers,
        peer,
        local,
        request_id,
        version,
        https,
        method,
        path,
        status,
        sent_headers,
        started,
    } = note;
    let state = state?;
    if !state.sampled() {
        return None;
    }
    let logged = access_path(path);
    let host = host_name(headers);
    let site = select_site(sites, host.as_deref())?;
    let route_path = state.final_uri.as_deref().unwrap_or(path);
    let decoded = percent_decode(route_path).unwrap_or_default();
    let decoded = if site.reply.core.merge_slashes {
        collapse_slashes(&decoded)
    } else {
        decoded
    };
    let location = select_location(&site.locations, &decoded)?;
    let uri = route_path
        .parse::<Uri>()
        .unwrap_or_else(|_| Uri::from_static("/"));
    let ask = Ask {
        method: method.clone(),
        uri,
        headers: headers.clone(),
    };
    let mut req = request_state(
        &ask,
        peer,
        site,
        https,
        http_vars,
        host.as_deref(),
        &decoded,
        version,
        local,
        request_id,
    );
    let client = access::client_ip(peer.ip(), &location.access.real_ip, headers);
    req.set_remote(client.to_string());
    req.set_remote_port(access::client_port(peer, &location.access.real_ip).to_string());
    req.otel_restore(state.clone());
    req.set_extra(&location.extra);
    req.otel_ensure_context();
    let state = req.otel_state().clone();
    req.set_access(vars::AccessValues {
        status,
        request_time: started.elapsed(),
        body_bytes_sent: 0,
        bytes_sent: 0,
        sent_headers: sent_headers.clone(),
    });
    let location_name = location_name(&location.kind);
    let host_value = if req.server_name.is_empty() {
        host.clone().unwrap_or_default()
    } else {
        req.server_name.clone()
    };
    let peer_addr = peer.ip().to_string();
    let request_content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.trim().parse::<u64>().ok())
        .unwrap_or(0);
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|value| value.to_str().ok());
    let now = otel::span::now_unix_nanos();
    let elapsed_nanos = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
    let meta = otel::span::SpanMeta {
        location_name: &location_name,
        method: method.as_str(),
        target_path: logged,
        scheme: if https { "https" } else { "http" },
        flavor: http_flavor(version),
        user_agent,
        request_content_length,
        status,
        host_name: &host_value,
        host_port: local.port(),
        peer_addr: &peer_addr,
        peer_port: peer.port(),
        start_unix_nanos: now.saturating_sub(elapsed_nanos),
        end_unix_nanos: now,
    };
    otel::span::build(&http_vars.otel, &state, &mut req, &meta)
}
