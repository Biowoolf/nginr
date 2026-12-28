use super::http3_conn::H3Body;
use super::*;

pub(super) struct Routed {
    pub(super) response: Response<RespBody>,
    pub(super) reply: Arc<Reply>,
    pub(super) proxied: bool,
    /// Значения `auth_request_set` для access_log текущего запроса.
    pub(super) auth_vars: HashMap<String, String>,
    /// OTel-состояние запроса, пережившее route() для лог-фазы.
    pub(super) otel: Option<otel::context::RequestState>,
}

pub(super) fn reply_for(headers: &HeaderMap, sites: &[Site], path: &str) -> Arc<Reply> {
    let host = host_name(headers);
    let Some(site) = select_site(sites, host.as_deref()) else {
        return Arc::new(Reply::default());
    };
    let Ok(decoded) = percent_decode(path) else {
        return Arc::clone(&site.reply);
    };
    let Ok(decoded) = normalize_path(&decoded) else {
        return Arc::clone(&site.reply);
    };
    let decoded = if site.reply.core.merge_slashes {
        collapse_slashes(&decoded)
    } else {
        decoded
    };
    select_location(&site.locations, &decoded)
        .map(|location| Arc::clone(&location.reply))
        .unwrap_or_else(|| Arc::clone(&site.reply))
}

/// Строка протокола для `$request`/строки запроса в CLF.
pub(super) fn request_protocol_line(version: Version) -> &'static str {
    match version {
        Version::HTTP_09 => "HTTP/0.9",
        Version::HTTP_10 => "HTTP/1.0",
        Version::HTTP_11 => "HTTP/1.1",
        Version::HTTP_2 => "HTTP/2.0",
        Version::HTTP_3 => "HTTP/3.0",
        _ => "HTTP/1.1",
    }
}

/// Оценка `$request_length`: строка запроса (метод, цель, версия) + заголовки,
/// как их видит hyper (имя: значение CRLF), + заявленный Content-Length.
/// Тело chunked и сжатые/бинарные заголовки HTTP/2–3 не измеряются побайтно:
/// для них это приближение, а не длина кадров на проводе.
pub(super) fn request_length_estimate(
    method: &Method,
    target: &str,
    version: Version,
    headers: &HeaderMap,
) -> u64 {
    let mut len =
        method.as_str().len() + 1 + target.len() + 1 + request_protocol_line(version).len() + 2;
    for (name, value) in headers.iter() {
        len = len
            .saturating_add(name.as_str().len())
            .saturating_add(2)
            .saturating_add(value.len())
            .saturating_add(2);
    }
    // Пустая строка после заголовков HTTP/1.x тоже пришла по сети.
    if request_protocol_line(version).starts_with("HTTP/1") {
        len = len.saturating_add(2);
    }
    if let Some(length) = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.trim().parse::<u64>().ok())
    {
        len = len.saturating_add(usize::try_from(length).unwrap_or(usize::MAX));
    }
    u64::try_from(len).unwrap_or(u64::MAX)
}

/// Оценка `$bytes_sent`: тело, фактически отданное транспорту, плюс
/// сериализованные заголовки ответа. Для HTTP/1.x это статус-строка + поля +
/// пустая строка; для HTTP/2–3 заголовки на проводе сжаты (HPACK/QPACK), тут
/// считается их несжатый размер. Точная длина байтов, которые hyper/h3
/// действительно вывели в сокет, наружу не отдаётся.
pub(super) fn response_header_bytes(protocol: &str, status: u16, headers: &HeaderMap) -> u64 {
    let mut len: u64 = 0;
    if protocol.starts_with("HTTP/1") {
        let reason = StatusCode::from_u16(status)
            .ok()
            .and_then(|code| code.canonical_reason())
            .unwrap_or("");
        len = len.saturating_add(protocol.len() as u64 + 1 + 3 + 1 + reason.len() as u64 + 2);
    }
    for (name, value) in headers.iter() {
        len = len
            .saturating_add(name.as_str().len() as u64)
            .saturating_add(2)
            .saturating_add(value.len() as u64)
            .saturating_add(2);
    }
    len.saturating_add(2)
}

pub(super) struct LogContext<'a> {
    pub(super) request_id: u64,
    pub(super) peer: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) https: bool,
    pub(super) method: &'a Method,
    pub(super) version: Version,
    pub(super) target: &'a str,
    pub(super) path: &'a str,
    pub(super) headers: &'a HeaderMap,
    pub(super) sent_headers: &'a HeaderMap,
    pub(super) sites: &'a [Site],
    pub(super) http_vars: &'a Arc<HttpVars>,
    pub(super) cache_status: Option<crate::proxy::CacheStatus>,
    pub(super) auth_vars: &'a HashMap<String, String>,
    pub(super) otel: Option<&'a otel::context::RequestState>,
    pub(super) otel_log_used: bool,
}

/// Собрать снимок для access_log: request-часть известна с заголовков,
/// `sent_headers` — уже после polish/apply_connection, тело и время добавятся
/// в `AccessBody::finish`.
pub(super) fn build_log_snapshot(ctx: LogContext<'_>) -> vars::LogSnapshot {
    let LogContext {
        request_id,
        peer,
        local,
        https,
        method,
        version,
        target,
        path,
        headers,
        sent_headers,
        sites,
        http_vars,
        cache_status,
        auth_vars,
        otel: otel_state,
        otel_log_used,
    } = ctx;
    let mut auth_vars = auth_vars.clone();
    let host_option = host_name(headers);
    let host = host_option.clone().unwrap_or_default();
    let site = select_site(sites, host_option.as_deref());
    let mut decoded = percent_decode(path).unwrap_or_else(|_| path.to_string());
    if let Ok(normalized) = normalize_path(&decoded) {
        decoded = normalized;
    }
    let (server_name, remote_ip, remote_port, secure, fastcgi, extra) = match site {
        Some(site) => {
            if site.reply.core.merge_slashes {
                decoded = collapse_slashes(&decoded);
            }
            let server_name = if site.names.iter().any(|name| name == &host) {
                host.clone()
            } else {
                site.names.first().cloned().unwrap_or_default()
            };
            // Как и при разборе location, real_ip выбирается по уровню
            // выбранного location, а не только server.
            let location = select_location(&site.locations, &decoded);
            let real_ip = location
                .map(|location| &location.access.real_ip)
                .unwrap_or(&site.access.real_ip);
            let secure = location.and_then(|location| location.extra.secure_link.clone());
            let fastcgi = location
                .and_then(|location| location.app.as_ref())
                .and_then(crate::apps::App::fastcgi_policy);
            let extra = location
                .map(|location| location.extra.clone())
                .unwrap_or_else(|| site.extra.clone());
            (
                server_name,
                access::client_ip(peer.ip(), real_ip, headers),
                access::client_port(peer, real_ip),
                secure,
                fastcgi,
                extra,
            )
        }
        None => (
            String::new(),
            peer.ip(),
            peer.port(),
            None,
            None,
            crate::extra::Extra::default(),
        ),
    };
    let log_context = match otel_state.and_then(otel::context::RequestState::context) {
        Some(context) => Some(context.clone()),
        None if otel_log_used => {
            let mode = otel_state
                .map(|state| state.level().context)
                .unwrap_or(extra.trace.context);
            Some(otel::context::create_context(headers, mode))
        }
        None => None,
    };
    if let Some(context) = log_context {
        auth_vars.insert("otel_trace_id".to_string(), context.trace_id_hex());
        auth_vars.insert("otel_span_id".to_string(), context.span_id_hex());
        auth_vars.insert("otel_parent_id".to_string(), context.parent_id_hex());
        auth_vars.insert(
            "otel_parent_sampled".to_string(),
            context.parent_sampled_value().to_string(),
        );
    }
    let args = target
        .split_once('?')
        .map(|(_, query)| query.to_string())
        .unwrap_or_default();
    let content_length = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let parts = vars::Parts {
        uri: decoded,
        args,
        request_uri: target.to_string(),
        host,
        remote_addr: remote_ip.to_string(),
        scheme: if https { "https" } else { "http" }.to_string(),
        method: method.as_str().to_string(),
        server_name,
        content_length,
        protocol: request_protocol_line(version).to_string(),
        remote_port: remote_port.to_string(),
        server_addr: local.ip().to_string(),
        server_port: local.port().to_string(),
        https,
        request_id: format!("{request_id:016x}"),
        request_length: request_length_estimate(method, target, version, headers),
    };
    vars::LogSnapshot {
        parts,
        headers: headers.clone(),
        sent_headers: sent_headers.clone(),
        http_vars: Arc::clone(http_vars),
        proxy: crate::server::proxy_protocol::current(),
        secure,
        fastcgi,
        extra,
        upstream_cache_status: cache_status
            .map(|status| status.as_str().to_string())
            .unwrap_or_default(),
        auth_vars,
    }
}

/// Normalize `.` and `..` path segments after percent-decoding. Rejects paths
/// that escape above the root. Duplicate slashes are preserved unless dot
/// segments are present, matching the existing `merge_slashes off` behavior.
pub(super) fn normalize_path(path: &str) -> Result<String, ()> {
    let mut segments: Vec<&str> = Vec::new();
    let mut changed = false;
    for segment in path.split(['/', '\\']) {
        match segment {
            "" => {}
            "." => changed = true,
            ".." => {
                changed = true;
                if segments.pop().is_none() {
                    return Err(());
                }
            }
            other => segments.push(other),
        }
    }
    if !changed {
        return Ok(path.to_string());
    }
    let trailing = path.ends_with('/')
        || path.ends_with('\\')
        || path.ends_with("/.")
        || path.ends_with("\\.")
        || path.ends_with("/..")
        || path.ends_with("\\..");
    let mut out = String::with_capacity(path.len());
    if path.starts_with('/') {
        out.push('/');
    }
    out.push_str(&segments.join("/"));
    if trailing && !out.ends_with('/') {
        out.push('/');
    }
    if out.is_empty() {
        out.push('/');
    }
    Ok(out)
}

/// `merge_slashes on`: схлопнуть подряд идущие `/` в нормализованном URI.
/// `$request_uri` строится из исходной цели до этого шага и не меняется.
pub(super) fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut previous = false;
    for ch in path.chars() {
        if ch == '/' {
            if previous {
                continue;
            }
            previous = true;
        } else {
            previous = false;
        }
        out.push(ch);
    }
    out
}

/// Применить `underscores_in_headers`/`ignore_invalid_headers` к заголовкам
/// запроса. Возвращает `true`, если запрос надо отклонить с 400.
///
/// Hyper уже отверг синтаксически невалидные имена (пробел, двоеточие,
/// управляющие символы) на уровне парсера; здесь отсекаются имена, которые
/// hyper принял как token, но nginx считает невалидными (не буквы/цифры/`-`,
/// а `_` — только при `underscores_in_headers on`).
pub(super) fn sanitize_headers(headers: &mut HeaderMap, core: &HttpCore) -> bool {
    let mut invalid: Vec<header::HeaderName> = Vec::new();
    for name in headers.keys() {
        let text = name.as_str();
        let underscore = text.bytes().any(|byte| byte == b'_');
        let bad_char = text
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_'));
        let is_invalid = bad_char || (underscore && !core.underscores_in_headers);
        if is_invalid && !invalid.contains(name) {
            invalid.push(name.clone());
        }
    }
    if invalid.is_empty() {
        return false;
    }
    if !core.ignore_invalid_headers {
        return true;
    }
    for name in invalid {
        headers.remove(name);
    }
    false
}

pub(super) fn server_header_value(tokens: ServerTokens) -> header::HeaderValue {
    let version = env!("CARGO_PKG_VERSION");
    let text = match tokens {
        ServerTokens::On => format!("nginr/{version}"),
        ServerTokens::Off => "nginr".to_string(),
        ServerTokens::Build => match option_env!("NGINR_BUILD_COMMIT") {
            Some(commit)
                if (7..=64).contains(&commit.len())
                    && commit.bytes().all(|byte| byte.is_ascii_hexdigit()) =>
            {
                format!("nginr/{version} (commit {})", commit.to_ascii_lowercase())
            }
            _ => format!("nginr/{version} (build)"),
        },
    };
    header::HeaderValue::from_str(&text)
        .unwrap_or_else(|_| header::HeaderValue::from_static("nginr"))
}

/// Финальные ядровые заголовки: `Server` по `server_tokens` и абсолютизация
/// относительного `Location` по `absolute_redirect`/`port_in_redirect`/
/// `server_name_in_redirect`. Как в nginx, абсолютизируется любой `Location`,
/// начинающийся с `/` (rewrite/return, статика, ответ upstream).
pub(super) fn finalize_core_response(
    response: &mut Response<RespBody>,
    reply: &Reply,
    request_headers: &HeaderMap,
    https: bool,
    local: SocketAddr,
    sites: &[Site],
) {
    if !response.headers().contains_key(header::SERVER) {
        response.headers_mut().insert(
            header::SERVER,
            server_header_value(reply.core.server_tokens),
        );
    }
    if !reply.core.absolute_redirect {
        return;
    }
    let locations: Vec<header::HeaderValue> = response
        .headers()
        .get_all(header::LOCATION)
        .iter()
        .cloned()
        .collect();
    if !locations
        .iter()
        .any(|value| value.as_bytes().first() == Some(&b'/'))
    {
        return;
    }
    let host = host_name(request_headers);
    let site = select_site(sites, host.as_deref());
    let mut authority = if reply.core.server_name_in_redirect {
        site.and_then(|site| site.names.first().cloned())
            .filter(|name| !name.is_empty())
            .or_else(|| host.clone())
            .unwrap_or_else(|| local.ip().to_string())
    } else {
        host.clone().unwrap_or_else(|| local.ip().to_string())
    };
    if authority.contains(':') && !authority.starts_with('[') {
        authority = format!("[{authority}]");
    }
    let mut prefix = String::from(if https { "https://" } else { "http://" });
    prefix.push_str(&authority);
    let default_port = if https { 443 } else { 80 };
    if reply.core.port_in_redirect && local.port() != default_port {
        prefix.push(':');
        prefix.push_str(&local.port().to_string());
    }
    let headers = response.headers_mut();
    headers.remove(header::LOCATION);
    for value in locations {
        if value.as_bytes().first() == Some(&b'/') {
            if let Ok(text) = value.to_str() {
                if let Ok(absolute) = header::HeaderValue::from_str(&format!("{prefix}{text}")) {
                    headers.append(header::LOCATION, absolute);
                    continue;
                }
            }
        }
        headers.append(header::LOCATION, value);
    }
}

enum LimitedCollectError {
    Limit,
    Io,
}

async fn collect_limited(
    mut body: RespBody,
    limit: u64,
) -> Result<(Bytes, HeaderMap), LimitedCollectError> {
    let mut output = Vec::new();
    let mut trailers = HeaderMap::new();
    while let Some(frame) = body.frame().await {
        let frame = match frame {
            Ok(frame) => frame,
            Err(_) => return Err(LimitedCollectError::Io),
        };
        match frame.into_data() {
            Ok(data) => {
                if data.is_empty() {
                    continue;
                }
                let next = (output.len() as u64).saturating_add(data.len() as u64);
                if next > limit {
                    return Err(LimitedCollectError::Limit);
                }
                output.extend_from_slice(&data);
            }
            Err(frame) => {
                if let Ok(map) = frame.into_trailers() {
                    for (name, value) in map.iter() {
                        trailers.append(name.clone(), value.clone());
                    }
                }
            }
        }
    }
    Ok((Bytes::from(output), trailers))
}

/// HTTP/1.1 отдаёт трейлеры только без `Content-Length`: иначе hyper
/// закончит ответ по длине и кадр трейлеров не уйдёт.
pub(super) async fn prepare_h1_trailers(
    mut response: Response<RespBody>,
    reply: &Reply,
    method: &Method,
    version: Version,
    max_response_body: u64,
) -> Response<RespBody> {
    if version != Version::HTTP_11
        || !reply.core.chunked_transfer_encoding
        || *method == Method::HEAD
        || matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        return response;
    }
    let configured = !reply.trailers.is_empty();
    let upstream = response
        .extensions()
        .get::<crate::proxy::PassUpstreamTrailers>()
        .is_some();
    if !configured && !upstream {
        return response;
    }
    response.headers_mut().remove(header::CONTENT_LENGTH);
    if !upstream {
        return response;
    }
    // hyper пишет H1-трейлер только если его имя уже стоит в `Trailer`.
    // Имена апстрима известны после тела, поэтому ответ собирается целиком,
    // но не больше допустимого размера тела ответа.
    let (parts, body) = response.into_parts();
    if body.size_hint().lower() > max_response_body {
        return text_response(StatusCode::BAD_GATEWAY);
    }
    let (bytes, trailers) = match collect_limited(body, max_response_body).await {
        Ok((bytes, trailers)) => (bytes, trailers),
        Err(_) => return text_response(StatusCode::BAD_GATEWAY),
    };
    let rebuilt = Response::from_parts(parts, empty_full(bytes));
    reply::attach_trailer_map(rebuilt, trailers)
}

/// `chunked_transfer_encoding off` для HTTP/1.1: hyper не умеет отдавать
/// ответ HTTP/1.1 без длины тела до EOF, поэтому ответы с неизвестной длиной
/// буферизуются и получают `Content-Length` (валидная альтернатива nginx,
/// который закрывает соединение). HTTP/2/3 не затрагиваются.
pub(super) async fn disable_chunked_framing(
    response: Response<RespBody>,
    method: &Method,
    max_response_body: u64,
) -> Response<RespBody> {
    let status = response.status();
    if *method == Method::HEAD
        || status.is_informational()
        || matches!(status, StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED)
    {
        return response;
    }
    let (mut parts, body) = response.into_parts();
    // Без chunked trailers недоступны: убираем hop-by-hop заголовки и
    // буферизуем тело, чтобы hyper выдал Content-Length вместо chunked.
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts.headers.remove(header::TRAILER);
    if parts.headers.contains_key(header::CONTENT_LENGTH) {
        return Response::from_parts(parts, body);
    }
    if body.size_hint().exact().is_some() {
        return Response::from_parts(parts, body);
    }
    if body.size_hint().lower() > max_response_body {
        return text_response(StatusCode::PAYLOAD_TOO_LARGE);
    }
    let bytes = match collect_limited(body, max_response_body).await {
        Ok((bytes, _)) => bytes,
        Err(LimitedCollectError::Limit) => return text_response(StatusCode::PAYLOAD_TOO_LARGE),
        Err(LimitedCollectError::Io) => return text_response(StatusCode::INTERNAL_SERVER_ERROR),
    };
    if let Ok(value) = header::HeaderValue::from_str(&bytes.len().to_string()) {
        parts.headers.insert(header::CONTENT_LENGTH, value);
    }
    Response::from_parts(parts, empty_full(bytes))
}

pub(super) fn apply_connection(
    response: &mut Response<RespBody>,
    headers: &HeaderMap,
    version: hyper::Version,
    reply: &Reply,
    request_number: u32,
) {
    if response.status() == StatusCode::SWITCHING_PROTOCOLS || version == Version::HTTP_2 {
        response.headers_mut().remove(header::CONNECTION);
        return;
    }
    let client_close = header_has_token(headers, header::CONNECTION, "close");
    let http10_close = version == hyper::Version::HTTP_10
        && !header_has_token(headers, header::CONNECTION, "keep-alive");
    let close = client_close
        || http10_close
        || reply.keepalive_timeout.is_zero()
        || request_number >= reply.keepalive_requests;
    if close {
        response.headers_mut().insert(
            header::CONNECTION,
            header::HeaderValue::from_static("close"),
        );
    } else {
        response.headers_mut().remove(header::CONNECTION);
    }
}

pub(super) fn field_over(headers: &HeaderMap, uri: &Uri, limit: usize) -> bool {
    let path = uri.path();
    let path_len = match uri.query() {
        Some(query) => path.len().saturating_add(1).saturating_add(query.len()),
        None => path.len(),
    };
    if path_len > limit {
        return true;
    }
    if uri
        .authority()
        .is_some_and(|authority| authority.as_str().len() > limit)
    {
        return true;
    }
    headers
        .iter()
        .any(|(name, value)| name.as_str().len() > limit || value.len() > limit)
}

pub(super) fn header_has_token(headers: &HeaderMap, name: header::HeaderName, token: &str) -> bool {
    headers.get_all(name).iter().any(|value| {
        value.to_str().ok().is_some_and(|text| {
            text.split(',')
                .any(|part| part.trim().eq_ignore_ascii_case(token))
        })
    })
}

/// Один lookup ACME-challenge с дочерним спаном. Токен и содержимое ответа
/// в атрибуты не попадают: только метод и нормализованный путь.
pub(super) fn acme_challenge_lookup(
    challenges: &crate::acme::ChallengeBoard,
    method: &Method,
    path: &str,
) -> Option<String> {
    let mut span = trace::start_child("acme.challenge", trace::SpanKind::Internal);
    if span.is_recording() {
        span.set_str("http.request.method", method.as_str().to_string());
        span.set_str("url.path", access_path(path).to_string());
    }
    let body = crate::acme::challenge(challenges, method, path);
    if span.is_recording() {
        span.set_bool("acme.found", body.is_some());
    }
    span.finish();
    body
}

pub(super) fn challenge_response(method: &Method, body: String) -> Response<RespBody> {
    let len = body.len();
    let bytes = if *method == Method::HEAD {
        Bytes::new()
    } else {
        Bytes::from(body)
    };
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = StatusCode::OK;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

pub(super) fn check_limits(headers: &HeaderMap, max_body: u64) -> Result<(), StatusCode> {
    let length = match content_length(headers) {
        Err(()) => return Err(StatusCode::BAD_REQUEST),
        Ok(length) => length,
    };
    if length.is_some() && headers.contains_key(header::TRANSFER_ENCODING) {
        return Err(StatusCode::BAD_REQUEST);
    }
    if let Some(len) = length {
        if len > max_body {
            return Err(StatusCode::PAYLOAD_TOO_LARGE);
        }
    }
    Ok(())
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
    text.parse::<u64>().map(Some).map_err(|_| ())
}

pub(super) struct Ask {
    pub(super) method: Method,
    pub(super) uri: Uri,
    pub(super) headers: HeaderMap,
}

pub(super) struct Scope<'a> {
    pub(super) peer: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) request_id: u64,
    pub(super) version: Version,
    pub(super) sites: &'a [Site],
    pub(super) max_body: u64,
    pub(super) max_response_body: u64,
    pub(super) max_header: usize,
    pub(super) read_timeout: Duration,
    pub(super) https: bool,
    pub(super) http_vars: &'a HttpVars,
    pub(super) files_only: bool,
    pub(super) h3_body: H3Body,
    pub(super) live: &'a extra::Live,
}

pub(super) fn effect_kind(effect: &Effect) -> &'static str {
    match effect {
        Effect::Last => "last",
        Effect::Break => "break",
        Effect::Fallthrough => "fallthrough",
        Effect::BadRequest => "bad_request",
        Effect::Redirect { .. } => "redirect",
        Effect::Body { .. } => "body",
    }
}

pub(super) async fn route(
    ask: &Ask,
    carried: &mut Option<Request<Incoming>>,
    scope: Scope<'_>,
) -> Routed {
    let Scope {
        peer,
        local,
        request_id,
        version,
        sites,
        max_body,
        max_response_body,
        max_header,
        read_timeout,
        https,
        http_vars,
        files_only,
        h3_body,
        live,
    } = scope;
    if sites.is_empty() {
        return plain(
            text_response(StatusCode::NOT_FOUND),
            Arc::new(Reply::default()),
            false,
        );
    }
    let raw_path = if ask.method == Method::CONNECT && !ask.uri.path().starts_with('/') {
        "/"
    } else {
        ask.uri.path()
    };
    let decoded = match percent_decode(raw_path) {
        Ok(path) if !path.as_bytes().contains(&0) => match normalize_path(&path) {
            Ok(path) => path,
            Err(()) => {
                return plain(
                    text_response(StatusCode::BAD_REQUEST),
                    Arc::new(Reply::default()),
                    false,
                )
            }
        },
        _ => {
            return plain(
                text_response(StatusCode::BAD_REQUEST),
                Arc::new(Reply::default()),
                false,
            )
        }
    };
    let host = host_name(&ask.headers);
    let mut site_span = trace::start_child("http.site_select", trace::SpanKind::Internal);
    let selected = select_site(sites, host.as_deref());
    let Some(site) = selected else {
        site_span.record_error("not_found");
        site_span.finish();
        return plain(
            text_response(StatusCode::NOT_FOUND),
            Arc::new(Reply::default()),
            false,
        );
    };
    // merge_slashes — http/server-уровень: нормализуем URI выбранного сервера
    // до location matching, $uri и файлового отображения; $request_uri ниже
    // остаётся исходным (request_state берёт ask.uri.path()).
    let decoded = if site.reply.core.merge_slashes {
        collapse_slashes(&decoded)
    } else {
        decoded
    };
    if site_span.is_recording() {
        site_span.set_bool("site.found", true);
        site_span.set_bool("site.default", site.default);
        if let Some(name) = site.names.first() {
            site_span.set_str("server.address", name.clone());
        }
    }
    site_span.finish();
    let gate = Gate {
        sites,
        max_body,
        max_response_body,
        max_header,
        live,
        https,
        http_vars,
    };
    let mut req = request_state(
        ask,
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
    req.set_extra(&site.extra);
    req.otel_begin_rewrite();
    // Server rewrite phase in nginx runs with the server-level loc_conf; для
    // `$document_root`/`$request_filename` это root/alias сервера (если он
    // задан). Внутри location ниже корень перепривязывается на каждом hop.
    req.set_document_root(
        site.reply
            .body
            .jail
            .as_ref()
            .map(|jail| (jail.base.clone(), jail.kind.clone())),
    );
    if let Some(target) = &site.redirect {
        // `return` на уровне server выполняется в rewrite-фазе до access:
        // auth-подзапрос и лимиты для него ещё не запускаются.
        let client = access::client_ip(peer.ip(), &site.access.real_ip, &ask.headers);
        req.set_remote(client.to_string());
        req.set_remote_port(access::client_port(peer, &site.access.real_ip).to_string());
        let mut ops = site.script.clone();
        ops.push(Op::Return(target.clone()));
        let effect = vars::run_ops(&ops, &mut req, site.rewrite_log);
        let reply = bake_reply(&site.reply, &mut req, &ask.headers);
        let response = effect_response(effect, &req);
        return finish(response, reply, false, SlotGuard::default(), &req);
    }
    let mut server_rewrite = (!site.script.is_empty())
        .then(|| trace::start_child("vars.rewrite", trace::SpanKind::Internal));
    if let Some(span) = server_rewrite.as_mut() {
        if span.is_recording() {
            span.set_str("rewrite.scope", "server".to_string());
            span.set_i64(
                "rewrite.rules",
                i64::try_from(site.script.len()).unwrap_or(i64::MAX),
            );
        }
    }
    let server_effect = if site.script.is_empty() {
        Effect::Fallthrough
    } else {
        vars::run_ops(&site.script, &mut req, site.rewrite_log)
    };
    if let Some(mut span) = server_rewrite.take() {
        if span.is_recording() {
            span.set_str("rewrite.effect", effect_kind(&server_effect).to_string());
        }
        span.finish();
    }
    if matches!(
        server_effect,
        Effect::Redirect { .. } | Effect::Body { .. } | Effect::BadRequest
    ) {
        // return/if из rewrite-фазы server тоже завершает запрос до access.
        let client = access::client_ip(peer.ip(), &site.access.real_ip, &ask.headers);
        req.set_remote(client.to_string());
        req.set_remote_port(access::client_port(peer, &site.access.real_ip).to_string());
        let reply = bake_reply(&site.reply, &mut req, &ask.headers);
        return finish(
            effect_response(server_effect, &req),
            reply,
            false,
            SlotGuard::default(),
            &req,
        );
    }
    let Some(mut index) = location_index(&site.locations, &req.uri) else {
        return plain(
            text_response(StatusCode::NOT_FOUND),
            bake_reply(&site.reply, &mut req, &ask.headers),
            false,
        );
    };
    // `internal;` — свойство выбранного location, а не унаследованный флаг.
    // Внешний запрос не может попасть сюда ни методом, ни query, ни путём с
    // percent-кодированием: путь уже декодирован, а маркер ставится только
    // внутренним перенаправлением ниже.
    if site.locations[index].access.internal && !req.internal_request {
        let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
        return plain(text_response(StatusCode::NOT_FOUND), reply, false);
    }
    // nginx: server rewrite → выбор location → rewrite этого location →
    // access (auth_request/auth_request_set) → content. Поэтому rewrite/return
    // выполняются до auth-подзапроса и не видят переменных auth_request_set.
    let initial_client = access::client_ip(
        peer.ip(),
        &site.locations[index].access.real_ip,
        &ask.headers,
    );
    req.set_remote(initial_client.to_string());
    req.set_remote_port(
        access::client_port(peer, &site.locations[index].access.real_ip).to_string(),
    );
    let server_headers = req.extra.len();
    // nginx: r->uri_changes стартует с 11; server rewrite с `last` тоже
    // считается внутренним переходом (uri_changed), поэтому сразу занимает
    // один слот из десяти.
    let mut hops: u8 = if matches!(server_effect, Effect::Last) {
        1
    } else {
        0
    };
    // ROUTE-03: try_files/index делают внутренние redirect'ы уже после
    // access-фазы. Как и nginx, limit_conn/limit_req списываются один раз на
    // главный запрос; слот limit_conn удерживается до конца обработки.
    let mut charged = false;
    let mut held_guard = SlotGuard::default();
    'route: loop {
        loop {
            req.extra.truncate(server_headers);
            let location = &site.locations[index];
            // Свой root/alias location — приоритетно; location без файлов
            // (proxy/grpc/stub_status) наследует root сервера, как в nginx.
            let document_root = location
                .files
                .as_ref()
                .map(|files| (files.base.clone(), location.kind.clone()))
                .or_else(|| {
                    site.reply
                        .body
                        .jail
                        .as_ref()
                        .map(|jail| (jail.base.clone(), jail.kind.clone()))
                });
            req.set_document_root(document_root);
            req.set_secure(location.extra.secure_link.clone());
            req.set_fastcgi(
                location
                    .app
                    .as_ref()
                    .and_then(crate::apps::App::fastcgi_policy),
            );
            req.set_extra(&location.extra);
            req.otel_begin_rewrite();
            let mut rewrite = (!location.script.is_empty())
                .then(|| trace::start_child("vars.rewrite", trace::SpanKind::Internal));
            if let Some(span) = rewrite.as_mut() {
                if span.is_recording() {
                    span.set_str("rewrite.scope", "location".to_string());
                    span.set_i64("rewrite.hop", i64::from(hops));
                    span.set_i64(
                        "rewrite.rules",
                        i64::try_from(location.script.len()).unwrap_or(i64::MAX),
                    );
                }
            }
            let effect = if location.script.is_empty() {
                Effect::Fallthrough
            } else {
                vars::run_ops(&location.script, &mut req, location.rewrite_log)
            };
            if let Some(mut span) = rewrite.take() {
                if span.is_recording() {
                    span.set_str("rewrite.effect", effect_kind(&effect).to_string());
                }
                span.finish();
            }
            match effect {
                Effect::Last => {
                    hops = hops.saturating_add(1);
                    if hops > 10 {
                        tracing::error!(
                            target: "rewrite",
                            "rewrite or internal redirection cycle while processing \"{}\"",
                            vars::sanitize_log_path(&req.uri)
                        );
                        let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                        return finish(
                            text_response(StatusCode::INTERNAL_SERVER_ERROR),
                            reply,
                            false,
                            SlotGuard::default(),
                            &req,
                        );
                    }
                    let Some(next) = location_index(&site.locations, &req.uri) else {
                        let reply = bake_reply(&site.reply, &mut req, &ask.headers);
                        return finish(
                            text_response(StatusCode::NOT_FOUND),
                            reply,
                            false,
                            SlotGuard::default(),
                            &req,
                        );
                    };
                    // rewrite ... last — внутреннее перенаправление nginx. С этого
                    // момента запрос вправе попасть в internal-location, и маркер
                    // сохраняется до конца обработки (как r->internal в nginx).
                    req.internal_request = true;
                    index = next;
                }
                Effect::BadRequest => {
                    let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
                    return finish(
                        text_response(StatusCode::BAD_REQUEST),
                        reply,
                        false,
                        SlotGuard::default(),
                        &req,
                    );
                }
                Effect::Redirect { .. } | Effect::Body { .. } => {
                    let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
                    return finish(
                        effect_response(effect, &req),
                        reply,
                        false,
                        SlotGuard::default(),
                        &req,
                    );
                }
                Effect::Break | Effect::Fallthrough => break,
            }
        }
        let effective_access = site.locations[index].access.for_method(ask.method.as_str());
        // Box: access-проверка с auth_request в debug не помещается в стек
        // опроса route вместе с Req и выбранным location.
        let screened = if charged {
            Box::pin(screen_req_uncharged(
                &effective_access,
                peer,
                &ask.headers,
                gate,
                &mut req,
            ))
            .await
        } else {
            Box::pin(screen_req(
                &effective_access,
                peer,
                &ask.headers,
                gate,
                true,
                &mut req,
            ))
            .await
        };
        if let Some((status, realm)) = screened.stop {
            if !charged {
                held_guard = screened.guard;
            }
            let reply = bake_reply(&site.locations[index].reply, &mut req, &ask.headers);
            return finish(
                deny_response(status, realm.as_deref(), &screened.challenge),
                reply,
                false,
                held_guard,
                &req,
            );
        }
        if !charged {
            held_guard = screened.guard;
            charged = true;
        }
        req.set_remote(screened.client.to_string());
        req.set_remote_port(screened.client_port.to_string());
        let client = screened.client;
        let client_port = screened.client_port;
        let guard = std::mem::take(&mut held_guard);
        let location = &site.locations[index];
        if location.extra.userid.mode != extra::UseridMode::Off {
            let cookie = ask
                .headers
                .get(hyper::header::COOKIE)
                .and_then(|value| value.to_str().ok());
            let _ = extra::userid_cookie(&location.extra.userid, https, cookie);
        }
        // Для proxy add_header со $upstream_cache_status вычисляется после
        // получения ответа upstream (request-time переменные уже раскрыты).
        let (mut reply, deferred_headers) = if location.proxy.is_some() {
            bake_reply_with(&location.reply, &mut req, &ask.headers, true)
        } else {
            (
                bake_reply(&location.reply, &mut req, &ask.headers),
                Vec::new(),
            )
        };
        // ROUTE-03: try_files (precontent) и index (content статического
        // location'а) выполняются до выбора обработчика; найденный index или
        // последний URI try_files — внутренний redirect с новым поиском location,
        // rewrite и access. Тело/метод при этом не трогаем.
        let pre = if let Some(files) = &location.files {
            precontent(
                files,
                &location.kind,
                &reply.core,
                location.proxy.is_none() && location.grpc.is_none() && location.app.is_none(),
                location.extra.random_index,
                matches!(ask.method, Method::GET | Method::HEAD | Method::POST),
                &mut req,
            )
            .await
        } else {
            Ok(PreContent::Proceed {
                uri: req.uri.clone(),
            })
        };
        match pre {
            Err(status) | Ok(PreContent::Error(status)) => {
                let Some(files) = location.files.as_ref() else {
                    let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                    return finish(text_response(status), reply, false, guard, &req);
                };
                let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                let head = ask.method == Method::HEAD;
                let response = error_response(files, status, head, &reply, &ask.headers).await;
                return finish(response, reply, false, guard, &req);
            }
            Ok(PreContent::Redirect { uri, args }) => {
                hops = hops.saturating_add(1);
                if hops > 10 {
                    tracing::error!(
                        target: "rewrite",
                        "rewrite or internal redirection cycle while processing \"{}\"",
                        vars::sanitize_log_path(&uri)
                    );
                    let reply = bake_reply(&location.reply, &mut req, &ask.headers);
                    return finish(
                        text_response(StatusCode::INTERNAL_SERVER_ERROR),
                        reply,
                        false,
                        guard,
                        &req,
                    );
                }
                req.uri = uri;
                req.args = args;
                req.internal_request = true;
                held_guard = guard;
                let Some(next) = location_index(&site.locations, &req.uri) else {
                    let reply = bake_reply(&site.reply, &mut req, &ask.headers);
                    return finish(
                        text_response(StatusCode::NOT_FOUND),
                        reply,
                        false,
                        held_guard,
                        &req,
                    );
                };
                index = next;
                continue 'route;
            }
            Ok(PreContent::Proceed { uri }) => {
                req.uri = uri;
            }
        }
        let target_uri = req.uri.clone();
        if let Some(proxy) = &location.proxy {
            if files_only && version != Version::HTTP_3 {
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            }
            let Some(request) = carried.take() else {
                if version == Version::HTTP_3 {
                    // CONNECT на H1 уходит в apps::connect и требует Request<Incoming>
                    // вместе с upgrade. На HTTP/3 апгрейд не создаём.
                    if ask.method == Method::CONNECT {
                        match content_length(&ask.headers) {
                            Err(()) => {
                                return finish(
                                    text_response(StatusCode::BAD_REQUEST),
                                    reply,
                                    true,
                                    guard,
                                    &req,
                                )
                            }
                            Ok(Some(len)) if len > max_body => {
                                return finish(
                                    text_response(StatusCode::PAYLOAD_TOO_LARGE),
                                    reply,
                                    true,
                                    guard,
                                    &req,
                                )
                            }
                            Ok(_) => {}
                        }
                        let bind_proxy;
                        let proxy: &crate::proxy::Proxy =
                            match proxy.resolve_bind_with_req(&mut req) {
                                Ok(Some(resolved)) => {
                                    bind_proxy = resolved;
                                    bind_proxy.as_ref()
                                }
                                Ok(None) => proxy,
                                Err(()) => {
                                    return finish(
                                        text_response(StatusCode::BAD_GATEWAY),
                                        reply,
                                        true,
                                        guard,
                                        &req,
                                    )
                                }
                            };
                        return match crate::apps::open_tunnel(proxy).await {
                            Ok(tunnel) => {
                                let _ = H3_TUNNEL.try_with(|slot| {
                                    *slot.lock().unwrap_or_else(|err| err.into_inner()) =
                                        Some(tunnel);
                                });
                                let mut response = Response::new(empty_body());
                                *response.status_mut() = StatusCode::OK;
                                finish(response, reply, true, guard, &req)
                            }
                            Err(response) => finish(response, reply, true, guard, &req),
                        };
                    }
                    let bind_proxy;
                    let proxy: &crate::proxy::Proxy = match proxy.resolve_bind_with_req(&mut req) {
                        Ok(Some(resolved)) => {
                            bind_proxy = resolved;
                            bind_proxy.as_ref()
                        }
                        Ok(None) => proxy,
                        Err(()) => {
                            return finish(
                                text_response(StatusCode::BAD_GATEWAY),
                                reply,
                                false,
                                guard,
                                &req,
                            )
                        }
                    };
                    let resolved_proxy;
                    let proxy: &crate::proxy::Proxy =
                        match resolve_proxy_request(proxy, &mut req, true) {
                            Ok(Some(resolved)) => {
                                resolved_proxy = resolved;
                                &resolved_proxy
                            }
                            Ok(None) => proxy,
                            Err(()) => {
                                return finish(
                                    text_response(StatusCode::INTERNAL_SERVER_ERROR),
                                    reply,
                                    false,
                                    guard,
                                    &req,
                                )
                            }
                        };
                    let authorized = ask.headers.contains_key(header::AUTHORIZATION);
                    let cache_key = if authorized {
                        None
                    } else {
                        proxy_cache_key(proxy, &mut req)
                    };
                    let (cache_bypass, cache_no_cache) = if authorized || proxy.cache.is_none() {
                        (false, false)
                    } else {
                        req.bind("proxy_host", proxy.host_label.clone());
                        (
                            cache_predicate(proxy, &proxy.cache_bypass, &mut req),
                            cache_predicate(proxy, &proxy.cache_no_cache, &mut req),
                        )
                    };
                    let mirror = mirror_dest(proxy, &site.locations, &mut req, authorized);
                    req.bind("proxy_host", proxy.host_label.clone());
                    let ctx = crate::proxy::Ctx {
                        peer: SocketAddr::new(client, client_port),
                        max_body,
                        max_header,
                        client_body: reply.client_body.clone(),
                        cache_key,
                        request_headers: ask.headers.clone(),
                        mirror_hop: false,
                        slice: location.reply.slice,
                        cache_bypass,
                        cache_no_cache,
                        https,
                        server_name: req.server_name.clone(),
                        server_addr: local.ip().to_string(),
                        server_port: local.port(),
                        request_id: format!("{request_id:016x}"),
                        cache_refresh: false,
                    };
                    // Тот же URI, что H1 получает через retarget: закодированный
                    // путь после rewrite и исходные аргументы.
                    let path = encode_path(&target_uri);
                    let path_and_query = if req.args.is_empty() {
                        path
                    } else {
                        format!("{path}?{}", req.args)
                    };
                    let body = match h3_body.collect(max_body, read_timeout).await {
                        Ok(body) => body,
                        Err(fail) => {
                            return finish(text_response(fail.status()), reply, false, guard, &req)
                        }
                    };
                    // Закрытие QUIC вызывает tasks.abort_all() и роняет future
                    // маршрута до заголовков апстрима. С директивой обмен живёт
                    // в своей задаче и дочитывает ответ, если получателя уже нет.
                    let mut response = if proxy.ignore_client_abort {
                        let kind = location.kind.clone();
                        let forward_proxy = proxy.clone();
                        let method = ask.method.clone();
                        let headers = ask.headers.clone();
                        let body = body.clone();
                        let target = target_uri.clone();
                        let trace_context = crate::trace::current();
                        let (tx, rx) = tokio::sync::oneshot::channel();
                        tokio::spawn(async move {
                            let forward = async move {
                                crate::proxy::forward_buffered(
                                    method,
                                    Version::HTTP_3,
                                    &path_and_query,
                                    headers,
                                    body,
                                    &kind,
                                    &forward_proxy,
                                    mirror,
                                    ctx,
                                    &target,
                                )
                                .await
                            };
                            let response = match trace_context {
                                Some(context) => crate::trace::in_context(context, forward).await,
                                None => forward.await,
                            };
                            if let Err(response) = tx.send(response) {
                                let mut body = response.into_body();
                                while let Some(frame) = body.frame().await {
                                    if frame.is_err() {
                                        break;
                                    }
                                }
                            }
                        });
                        match rx.await {
                            Ok(response) => response,
                            Err(_) => {
                                return finish(
                                    text_response(StatusCode::INTERNAL_SERVER_ERROR),
                                    reply,
                                    false,
                                    guard,
                                    &req,
                                )
                            }
                        }
                    } else {
                        crate::proxy::forward_buffered(
                            ask.method.clone(),
                            Version::HTTP_3,
                            &path_and_query,
                            ask.headers.clone(),
                            body,
                            &location.kind,
                            proxy,
                            mirror,
                            ctx,
                            &target_uri,
                        )
                        .await
                    };
                    if !deferred_headers.is_empty() {
                        let status = response
                            .extensions()
                            .get::<crate::proxy::CacheStatus>()
                            .map(|status| status.as_str())
                            .unwrap_or("");
                        req.bind("upstream_cache_status", status.to_string());
                        finish_deferred_headers(&mut reply, &deferred_headers, &mut req);
                    }
                    if proxy.force_ranges {
                        response = crate::proxy::force_ranges_response(
                            response,
                            &ask.headers,
                            reply.max_ranges,
                        );
                    }
                    if proxy.intercept_errors {
                        let status = response.status();
                        if status.as_u16() >= 300 {
                            if let Some(files) = &location.files {
                                if files.error_page.contains_key(&status.as_u16()) {
                                    let head = ask.method == Method::HEAD;
                                    let mut page =
                                        error_response(files, status, head, &reply, &ask.headers)
                                            .await;
                                    if status == StatusCode::UNAUTHORIZED {
                                        for value in
                                            response.headers().get_all(header::WWW_AUTHENTICATE)
                                        {
                                            page.headers_mut()
                                                .append(header::WWW_AUTHENTICATE, value.clone());
                                        }
                                    }
                                    return finish(page, reply, false, guard, &req);
                                }
                            }
                        }
                    }
                    if proxy.ignore_client_abort {
                        response = crate::proxy::ignore_client_abort_response(response);
                    }
                    return finish(response, reply, true, guard, &req);
                }
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            };
            if request.method() == Method::CONNECT {
                let bind_proxy;
                let proxy: &crate::proxy::Proxy = match proxy.resolve_bind_with_req(&mut req) {
                    Ok(Some(resolved)) => {
                        bind_proxy = resolved;
                        bind_proxy.as_ref()
                    }
                    Ok(None) => proxy,
                    Err(()) => {
                        return finish(
                            text_response(StatusCode::BAD_GATEWAY),
                            reply,
                            true,
                            guard,
                            &req,
                        )
                    }
                };
                let response = crate::apps::connect(request, proxy, max_body).await;
                return finish(response, reply, true, guard, &req);
            }
            let request = match retarget(request, &target_uri, &req.args) {
                Ok(request) => request,
                Err(response) => return finish(response, reply, true, guard, &req),
            };
            // `proxy_set_header`/`proxy_method`/`proxy_set_body` с переменными
            // раскрываются здесь, ПОСЛЕ access/auth, поэтому видят значения
            // `auth_request_set`; legacy-значения раскрывает proxy::protocol.
            let bind_proxy;
            let proxy: &crate::proxy::Proxy = match proxy.resolve_bind_with_req(&mut req) {
                Ok(Some(resolved)) => {
                    bind_proxy = resolved;
                    bind_proxy.as_ref()
                }
                Ok(None) => proxy,
                Err(()) => {
                    return finish(
                        text_response(StatusCode::BAD_GATEWAY),
                        reply,
                        false,
                        guard,
                        &req,
                    )
                }
            };
            let resolved_proxy;
            let proxy: &crate::proxy::Proxy = match resolve_proxy_request(proxy, &mut req, true) {
                Ok(Some(resolved)) => {
                    resolved_proxy = resolved;
                    &resolved_proxy
                }
                Ok(None) => proxy,
                Err(()) => {
                    return finish(
                        text_response(StatusCode::INTERNAL_SERVER_ERROR),
                        reply,
                        false,
                        guard,
                        &req,
                    )
                }
            };
            let authorized = request.headers().contains_key(header::AUTHORIZATION);
            let cache_key = if authorized {
                None
            } else {
                proxy_cache_key(proxy, &mut req)
            };
            let (cache_bypass, cache_no_cache) = if authorized || proxy.cache.is_none() {
                (false, false)
            } else {
                req.bind("proxy_host", proxy.host_label.clone());
                (
                    cache_predicate(proxy, &proxy.cache_bypass, &mut req),
                    cache_predicate(proxy, &proxy.cache_no_cache, &mut req),
                )
            };
            let mirror = mirror_dest(proxy, &site.locations, &mut req, authorized);
            // mirror_dest перебиндивает proxy_host на цель зеркала; вернём
            // основной, чтобы отложенные add_header видели правильную переменную.
            req.bind("proxy_host", proxy.host_label.clone());
            let ctx = crate::proxy::Ctx {
                peer: SocketAddr::new(client, client_port),
                max_body,
                max_header,
                client_body: reply.client_body.clone(),
                cache_key,
                request_headers: request.headers().clone(),
                mirror_hop: false,
                slice: location.reply.slice,
                cache_bypass,
                cache_no_cache,
                https,
                server_name: req.server_name.clone(),
                server_addr: local.ip().to_string(),
                server_port: local.port(),
                request_id: format!("{request_id:016x}"),
                cache_refresh: false,
            };
            // PROXY-05: hyper drops a request future when its client
            // connection goes away. With `proxy_ignore_client_abort on` the
            // whole upstream exchange therefore runs in an owned task; if
            // the client-side route future disappears before headers, the
            // task still consumes the response body to completion (and so
            // finishes cache store / releases the upstream connection).
            // Without the directive the old in-line future/cancellation
            // semantics are preserved exactly.
            let mut response = if proxy.ignore_client_abort {
                let kind = location.kind.clone();
                let forward_proxy = proxy.clone();
                let target = target_uri.clone();
                let trace_context = crate::trace::current();
                let (tx, rx) = tokio::sync::oneshot::channel();
                tokio::spawn(async move {
                    let forward = async move {
                        Box::pin(crate::proxy::forward(
                            request,
                            &kind,
                            &forward_proxy,
                            mirror,
                            ctx,
                            &target,
                        ))
                        .await
                    };
                    let response = match trace_context {
                        Some(context) => crate::trace::in_context(context, forward).await,
                        None => forward.await,
                    };
                    // If the route future is gone (client disconnect or
                    // cancellation), tx.send gives the response back. Drain
                    // it here instead of dropping the upstream body.
                    if let Err(response) = tx.send(response) {
                        let mut body = response.into_body();
                        while let Some(frame) = body.frame().await {
                            if frame.is_err() {
                                break;
                            }
                        }
                    }
                });
                match rx.await {
                    Ok(response) => response,
                    Err(_) => {
                        return finish(
                            text_response(StatusCode::INTERNAL_SERVER_ERROR),
                            reply,
                            false,
                            guard,
                            &req,
                        )
                    }
                }
            } else {
                Box::pin(crate::proxy::forward(
                    request,
                    &location.kind,
                    proxy,
                    mirror,
                    ctx,
                    &target_uri,
                ))
                .await
            };
            if !deferred_headers.is_empty() {
                let status = response
                    .extensions()
                    .get::<crate::proxy::CacheStatus>()
                    .map(|status| status.as_str())
                    .unwrap_or("");
                req.bind("upstream_cache_status", status.to_string());
                finish_deferred_headers(&mut reply, &deferred_headers, &mut req);
            }
            if proxy.force_ranges {
                response =
                    crate::proxy::force_ranges_response(response, &ask.headers, reply.max_ranges);
            }
            // PROXY-05: like fastcgi_intercept_errors, an upstream response
            // is replaced by the configured error_page only when interception
            // is enabled AND the effective error_page map has an entry for
            // the upstream status. This also covers the 502/504 produced by
            // this proxy layer (e.g. a refused upstream connect).
            if proxy.intercept_errors {
                let status = response.status();
                if status.as_u16() >= 300 {
                    if let Some(files) = &location.files {
                        if files.error_page.contains_key(&status.as_u16()) {
                            let head = ask.method == Method::HEAD;
                            let mut page =
                                error_response(files, status, head, &reply, &ask.headers).await;
                            // nginx carries WWW-Authenticate from an intercepted
                            // 401 response to the error page (and nothing else).
                            if status == StatusCode::UNAUTHORIZED {
                                for value in response.headers().get_all(header::WWW_AUTHENTICATE) {
                                    page.headers_mut()
                                        .append(header::WWW_AUTHENTICATE, value.clone());
                                }
                            }
                            return finish(page, reply, false, guard, &req);
                        }
                    }
                }
            }
            if proxy.ignore_client_abort {
                response = crate::proxy::ignore_client_abort_response(response);
            }
            return finish(response, reply, true, guard, &req);
        }
        if let Some(grpc) = &location.grpc {
            if files_only && version != Version::HTTP_3 {
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            }
            if ask.method == Method::CONNECT {
                return finish(method_not_allowed(), reply, true, guard, &req);
            }
            // `grpc_set_header`/`grpc_ssl_name` с переменными раскрываются
            // после access-фазы, как и proxy_set_header у HTTP-прокси.
            let resolved_grpc;
            let grpc: &crate::grpc::Grpc = match grpc.resolve_request(&mut req) {
                Ok(Some(resolved)) => {
                    resolved_grpc = resolved;
                    &resolved_grpc
                }
                Ok(None) => grpc,
                Err(()) => {
                    return finish(
                        text_response(StatusCode::INTERNAL_SERVER_ERROR),
                        reply,
                        false,
                        guard,
                        &req,
                    )
                }
            };
            let response = if version == Version::HTTP_3 {
                let path = encode_path(&target_uri);
                let path_and_query = if req.args.is_empty() {
                    path
                } else {
                    format!("{path}?{}", req.args)
                };
                let body = match h3_body.collect(max_body, read_timeout).await {
                    Ok(body) => body,
                    Err(fail) => {
                        return finish(text_response(fail.status()), reply, false, guard, &req)
                    }
                };
                crate::grpc::forward_buffered(
                    ask.method.clone(),
                    &path_and_query,
                    ask.headers.clone(),
                    body,
                    grpc,
                    crate::grpc::Ctx {
                        peer: SocketAddr::new(client, client_port),
                        max_body,
                        http2: true,
                    },
                )
                .await
            } else {
                let Some(request) = carried.take() else {
                    return finish(
                        text_response(StatusCode::NOT_IMPLEMENTED),
                        reply,
                        false,
                        guard,
                        &req,
                    );
                };
                let http2 = request.version() == Version::HTTP_2;
                let request = match retarget(request, &target_uri, &req.args) {
                    Ok(request) => request,
                    Err(response) => return finish(response, reply, true, guard, &req),
                };
                crate::grpc::forward(
                    request,
                    grpc,
                    crate::grpc::Ctx {
                        peer: SocketAddr::new(client, client_port),
                        max_body,
                        http2,
                    },
                )
                .await
            };
            // GRPC-01: как proxy_intercept_errors/fastcgi_intercept_errors —
            // только при enable+совпадении error_page для HTTP-статуса >=300;
            // исходный gRPC-ответ (заголовки/тело/трейлеры) отбрасывается.
            // gRPC-ошибки с HTTP 200 и grpc-status в трейлерах не перехватываются.
            if grpc.intercept_errors {
                let status = response.status();
                if status.as_u16() >= 300 {
                    if let Some(files) = &location.files {
                        if files.error_page.contains_key(&status.as_u16()) {
                            let head = ask.method == Method::HEAD;
                            let mut page =
                                error_response(files, status, head, &reply, &ask.headers).await;
                            // nginx переносит WWW-Authenticate перехваченного 401.
                            if status == StatusCode::UNAUTHORIZED {
                                for value in response.headers().get_all(header::WWW_AUTHENTICATE) {
                                    page.headers_mut()
                                        .append(header::WWW_AUTHENTICATE, value.clone());
                                }
                            }
                            return finish(page, reply, false, guard, &req);
                        }
                    }
                }
            }
            return finish(response, reply, true, guard, &req);
        }
        if let Some(app) = &location.app {
            if files_only && version != Version::HTTP_3 {
                return finish(
                    text_response(StatusCode::NOT_IMPLEMENTED),
                    reply,
                    false,
                    guard,
                    &req,
                );
            }
            if ask.method == Method::CONNECT {
                return finish(method_not_allowed(), reply, false, guard, &req);
            }
            let response = if version == Version::HTTP_3 {
                let body = match h3_body.collect(max_body, read_timeout).await {
                    Ok(body) => body,
                    Err(fail) => {
                        return finish(text_response(fail.status()), reply, false, guard, &req)
                    }
                };
                crate::apps::forward_buffered(
                    ask.method.clone(),
                    ask.headers.clone(),
                    body,
                    app,
                    &mut req,
                    max_body,
                )
                .await
            } else {
                let Some(request) = carried.take() else {
                    return finish(
                        text_response(StatusCode::NOT_IMPLEMENTED),
                        reply,
                        false,
                        guard,
                        &req,
                    );
                };
                crate::apps::forward(request, app, &mut req, max_body, &reply.client_body).await
            };
            // FCGI-02: nginx only intercepts a FastCGI response when
            // `fastcgi_intercept_errors on` and the effective error_page map has
            // an entry for the upstream status. Without a matching entry the
            // upstream response passes through unchanged
            // (ngx_http_upstream_intercept_errors returns NGX_DECLINED).
            // On a match the upstream body/headers are dropped and the existing
            // error_page machinery serves the configured internal file with the
            // original status.
            if app.intercept_errors() {
                let status = response.status();
                if status.as_u16() >= 300 {
                    if let Some(files) = &location.files {
                        if files.error_page.contains_key(&status.as_u16()) {
                            let head = ask.method == Method::HEAD;
                            let mut page =
                                error_response(files, status, head, &reply, &ask.headers).await;
                            // nginx carries WWW-Authenticate from an intercepted
                            // 401 response to the error page (and nothing else).
                            if status == StatusCode::UNAUTHORIZED {
                                for value in response.headers().get_all(header::WWW_AUTHENTICATE) {
                                    page.headers_mut()
                                        .append(header::WWW_AUTHENTICATE, value.clone());
                                }
                            }
                            return finish(page, reply, false, guard, &req);
                        }
                    }
                }
            }
            return finish(response, reply, true, guard, &req);
        }
        let head = ask.method == Method::HEAD;
        if location.extra.empty_gif {
            let response = if head || ask.method == Method::GET {
                empty_gif_response(head, &reply, &ask.headers)
            } else {
                text_response(StatusCode::METHOD_NOT_ALLOWED)
            };
            return finish(response, reply, false, guard, &req);
        }
        if head || ask.method == Method::GET {
            let xslt_values = extra::xslt_values(&location.extra, Some(&mut req));
            let response = static_answer(
                location,
                &target_uri,
                FileRead {
                    head,
                    query: ask.uri.query(),
                    max_body: max_response_body,
                    xslt: &xslt_values,
                },
                &ask.headers,
                https,
                live,
                &reply,
            )
            .await;
            return finish(response, reply, false, guard, &req);
        }
        if location.extra.dav.allows(ask.method.as_str()) {
            let response = dav_answer(
                location,
                &target_uri,
                ask,
                carried.take(),
                max_body,
                https,
                read_timeout,
            )
            .await;
            return finish(response, reply, false, guard, &req);
        }
        return finish(method_denied(location.extra.dav), reply, false, guard, &req);
    }
}
