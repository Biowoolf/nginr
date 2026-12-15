//! Заголовки и метаданные gRPC: исходящие/клиентские заголовки, hop-by-hop, grpc-status, URI и ответ.

use super::*;

pub(super) fn grpc_status(headers: &HeaderMap) -> Option<i64> {
    let text = headers.get("grpc-status")?.to_str().ok()?;
    text.trim().parse::<i32>().ok().map(i64::from)
}

pub(super) struct Ask<'a> {
    pub(super) method: &'a Method,
    pub(super) headers: &'a HeaderMap,
    pub(super) target: &'a str,
}

pub(super) fn request_target(uri: &Uri) -> String {
    uri.path_and_query()
        .map(|value| value.as_str().to_string())
        .filter(|value| value.starts_with('/'))
        .unwrap_or_else(|| "/".to_string())
}

pub(super) fn upstream_uri(tls: bool, addr: SocketAddr, target: &str) -> Result<Uri, ()> {
    if !target.starts_with('/') {
        return Err(());
    }
    let scheme = if tls { "https" } else { "http" };
    format!("{scheme}://{addr}{target}").parse().map_err(|_| ())
}

pub(super) fn outgoing(client: &HeaderMap, grpc: &Grpc, ctx: &Ctx, addr: SocketAddr) -> HeaderMap {
    let host = addr.to_string();
    let skip = hop_names(client);
    let mut headers = HeaderMap::new();
    for (name, value) in client.iter() {
        // Host клиента указывает на nginr. В HTTP/2 :authority берётся из адреса
        // апстрима, и чужой Host строгий сервер отвергает. Адрес апстрима ставится ниже.
        if skip.contains(name) || name == header::CONTENT_LENGTH || name == header::HOST {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }
    for set in &grpc.headers {
        apply_set(&mut headers, set, &host, client, ctx);
    }
    if !headers.contains_key(header::CONTENT_TYPE) {
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/grpc"),
        );
    }
    if !headers.contains_key(header::HOST) {
        if let Ok(value) = HeaderValue::from_str(&host) {
            headers.insert(header::HOST, value);
        }
    }
    headers.insert(header::TE, HeaderValue::from_static("trailers"));
    headers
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

pub(super) fn to_client(
    response: Response<Incoming>,
    grpc: &Grpc,
    http2: bool,
    attempt: Option<Span>,
    attempt_ctx: Option<TraceContext>,
    initial_status: Option<i64>,
) -> Response<RespBody> {
    let (parts, incoming) = response.into_parts();
    let mut headers = strip(&parts.headers, &grpc.hide);
    if http2 {
        headers.remove(header::CONTENT_LENGTH);
    }
    let trace = match (attempt, attempt_ctx) {
        (Some(mut attempt), Some(ctx)) if attempt.is_recording() && ctx.is_recording() => {
            let mut body = trace::start_child_with(&ctx, "grpc.response_body", SpanKind::Internal);
            if body.is_recording() {
                if let Some(status) = initial_status {
                    attempt.set_i64("grpc.status", status);
                    body.set_i64("grpc.status", status);
                }
                Some(GrpcBodyTrace {
                    attempt: Some(attempt),
                    attempt_ctx: ctx,
                    body: Some(body),
                })
            } else {
                if let Some(status) = initial_status {
                    attempt.set_i64("grpc.status", status);
                }
                attempt.finish();
                None
            }
        }
        (attempt, _) => {
            if let Some(mut attempt) = attempt {
                if let Some(status) = initial_status {
                    attempt.set_i64("grpc.status", status);
                }
                attempt.finish();
            }
            None
        }
    };
    let body = UpBody {
        inner: incoming,
        timeout: grpc.read_timeout,
        sleep: None,
        trailers: http2,
        hide: grpc.hide.clone(),
        trace,
        body_timer: crate::metrics::PhaseTimer::start(crate::metrics::HistogramKind::GrpcBody),
    }
    .boxed();
    let mut out = Response::new(body);
    *out.status_mut() = parts.status;
    *out.headers_mut() = headers;
    out
}

pub(super) fn strip(headers: &HeaderMap, hide: &[String]) -> HeaderMap {
    let skip = hop_names(headers);
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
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

pub(super) fn content_length(headers: &HeaderMap) -> Result<Option<u64>, ()> {
    let mut values = headers.get_all(header::CONTENT_LENGTH).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(());
    }
    let text = first.to_str().map_err(|_| ())?;
    if text.is_empty() {
        return Err(());
    }
    text.parse().map(Some).map_err(|_| ())
}
