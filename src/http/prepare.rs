use super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn request_state<'a>(
    ask: &Ask,
    peer: SocketAddr,
    site: &Site,
    https: bool,
    http_vars: &'a HttpVars,
    host: Option<&str>,
    decoded: &str,
    version: Version,
    local: SocketAddr,
    request_id: u64,
) -> vars::Req<'a> {
    let client = access::client_ip(peer.ip(), &site.access.real_ip, &ask.headers);
    let host = host.unwrap_or("").to_string();
    let server_name = if site.names.iter().any(|name| name == &host) {
        host.clone()
    } else {
        site.names.first().cloned().unwrap_or_default()
    };
    let args = ask.uri.query().unwrap_or("").to_string();
    let mut request_uri = ask.uri.path().to_string();
    if !args.is_empty() {
        request_uri.push('?');
        request_uri.push_str(&args);
    }
    let content_length = ask
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .unwrap_or("")
        .to_string();
    let protocol = request_protocol_line(version).to_string();
    let target = ask
        .uri
        .path_and_query()
        .map(|value| value.as_str())
        .unwrap_or_else(|| ask.uri.path());
    let request_length = request_length_estimate(&ask.method, target, version, &ask.headers);
    vars::Req::from_parts(
        vars::Parts {
            uri: decoded.to_string(),
            args,
            request_uri,
            host,
            remote_addr: client.to_string(),
            scheme: if https { "https" } else { "http" }.to_string(),
            method: ask.method.as_str().to_string(),
            server_name,
            content_length,
            protocol,
            remote_port: access::client_port(peer, &site.access.real_ip).to_string(),
            server_addr: local.ip().to_string(),
            server_port: local.port().to_string(),
            https,
            request_id: format!("{request_id:016x}"),
            request_length,
        },
        ask.headers.clone(),
        http_vars,
    )
}

pub(super) fn location_index(locations: &[Location], path: &str) -> Option<usize> {
    let chosen = select_location(locations, path)?;
    locations
        .iter()
        .position(|location| std::ptr::eq(location, chosen))
}

pub(super) fn effect_response(effect: Effect, req: &vars::Req<'_>) -> Response<RespBody> {
    match effect {
        Effect::Redirect { status } => redirect_to(status, &req.redirect_location),
        Effect::Body { status } => literal_response(status, &req.body_text),
        Effect::BadRequest => text_response(StatusCode::BAD_REQUEST),
        Effect::Fallthrough | Effect::Break | Effect::Last => {
            text_response(StatusCode::INTERNAL_SERVER_ERROR)
        }
    }
}

pub(super) fn redirect_to(status: u16, location: &str) -> Response<RespBody> {
    let Ok(status) = StatusCode::from_u16(status) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let Ok(value) = header::HeaderValue::from_str(location) else {
        return text_response(StatusCode::BAD_REQUEST);
    };
    let bytes = Bytes::from("перенаправление\n");
    let len = bytes.len();
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::LOCATION, value);
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(length) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, length);
    }
    response
}

pub(super) fn literal_response(status: u16, body: &str) -> Response<RespBody> {
    let Ok(status) = StatusCode::from_u16(status) else {
        return text_response(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let bytes = Bytes::from(body.to_string());
    let len = bytes.len();
    let mut response = Response::new(empty_full(bytes));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    if let Ok(value) = header::HeaderValue::from_str(&len.to_string()) {
        headers.insert(header::CONTENT_LENGTH, value);
    }
    response
}

/// Заголовок `add_header`, значение которого зависит от
/// `$upstream_cache_status`: его нельзя вычислить до похода в proxy.
pub(super) struct DeferredHeader {
    pub(super) index: usize,
    pub(super) name: String,
    pub(super) value: vars::Template,
    pub(super) always: bool,
}

pub(super) const SSI_SNAPSHOT_MAX_HEADERS: usize = 128;
pub(super) const SSI_SNAPSHOT_MAX_BYTES: usize = 64 * 1024;

/// Snapshot request headers for SSI `$http_*` lookups. This is intentionally a
/// bounded copy of every header value (nginx exposes Authorization/Cookie too);
/// names use nginx's lower-case `-` -> `_` form and duplicates join with ", ".
pub(super) fn ssi_request_headers_snapshot(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = Vec::new();
    let mut bytes = 0usize;
    for (name, value) in headers.iter() {
        let Ok(text) = value.to_str() else {
            continue;
        };
        let normalized: String = name
            .as_str()
            .bytes()
            .map(|byte| {
                let byte = if byte == b'-' {
                    b'_'
                } else {
                    byte.to_ascii_lowercase()
                };
                char::from(byte)
            })
            .collect();
        if let Some((_, existing)) = out
            .iter_mut()
            .find(|(key, _)| key.as_str() == normalized.as_str())
        {
            let extra = 2usize.saturating_add(text.len());
            if bytes.saturating_add(extra) > SSI_SNAPSHOT_MAX_BYTES {
                continue;
            }
            existing.push_str(", ");
            existing.push_str(text);
            bytes += extra;
            continue;
        }
        if out.len() >= SSI_SNAPSHOT_MAX_HEADERS {
            continue;
        }
        let needed = normalized.len().saturating_add(text.len());
        if bytes.saturating_add(needed) > SSI_SNAPSHOT_MAX_BYTES {
            continue;
        }
        bytes += needed;
        out.push((normalized, text.to_string()));
    }
    out
}

fn bake_idle(reply: &Reply, extra_empty: bool) -> bool {
    reply.headers.is_empty()
        && reply.trailers.is_empty()
        && extra_empty
        && !reply.body.ssi
        && reply.body.sub_filters.is_empty()
}

pub(super) fn bake_reply(
    reply: &Arc<Reply>,
    req: &mut vars::Req<'_>,
    request_headers: &HeaderMap,
) -> Arc<Reply> {
    bake_reply_with(reply, req, request_headers, false).0
}

pub(super) fn bake_reply_with(
    reply: &Arc<Reply>,
    req: &mut vars::Req<'_>,
    request_headers: &HeaderMap,
    defer_cache_status: bool,
) -> (Arc<Reply>, Vec<DeferredHeader>) {
    if !defer_cache_status && bake_idle(reply, req.extra.is_empty()) {
        return (Arc::clone(reply), Vec::new());
    }
    let mut out = (**reply).clone();
    let mut headers = Vec::new();
    let mut deferred = Vec::new();
    let owned: Vec<AddHeader> = reply.headers.clone();
    let extra = req.extra.clone();
    for item in &owned {
        bake_or_defer(
            &item.name,
            &item.value,
            item.always,
            req,
            defer_cache_status,
            &mut headers,
            &mut deferred,
        );
    }
    let mut trailers = Vec::new();
    for item in &reply.trailers {
        if let Some(trailer) = bake_header(&item.name, &item.value, item.always, req) {
            trailers.push(trailer);
        }
    }
    out.trailers = trailers;
    for item in &extra {
        bake_or_defer(
            &item.name,
            &item.value,
            item.always,
            req,
            defer_cache_status,
            &mut headers,
            &mut deferred,
        );
    }
    out.headers = headers;
    out.body.doc_uri = req.uri.clone();
    if out.body.ssi {
        let document_root = req.get("document_root");
        out.body.set_ssi_request_snapshot(
            req.uri.clone(),
            req.args.clone(),
            req.request_uri.clone(),
            req.method.clone(),
            document_root,
            ssi_request_headers_snapshot(request_headers),
        );
    }
    if !out.body.sub_filters.is_empty() {
        let mut baked = Vec::with_capacity(out.body.sub_filters.len());
        for pair in &out.body.sub_filters {
            // nginx: complex value обеих частей раскрывается на запрос;
            // раскрытый шаблон поиска дополнительно приводится к нижнему
            // регистру (сравнение всегда регистронезависимое).
            let (Ok(search), Ok(replacement)) =
                (req.expand(&pair.search), req.expand(&pair.replacement))
            else {
                continue;
            };
            baked.push(crate::config::SubFilter {
                search: vars::Template::literal(search.to_ascii_lowercase()),
                replacement: vars::Template::literal(replacement),
            });
        }
        out.body.sub_filters = baked;
    }
    (Arc::new(out), deferred)
}

pub(super) fn bake_or_defer(
    name: &str,
    value: &vars::Template,
    always: bool,
    req: &mut vars::Req<'_>,
    defer_cache_status: bool,
    headers: &mut Vec<AddHeader>,
    deferred: &mut Vec<DeferredHeader>,
) {
    if defer_cache_status && value.mentions("upstream_cache_status") {
        deferred.push(DeferredHeader {
            index: headers.len(),
            name: name.to_string(),
            value: value.clone(),
            always,
        });
        // Пока оставляем шаблон; до вызова polish он будет заменён
        // вычисленным литералом (apply_add_headers не умеет шаблоны).
        headers.push(AddHeader {
            name: name.to_string(),
            value: value.clone(),
            always,
        });
        return;
    }
    if let Some(header) = bake_header(name, value, always, req) {
        headers.push(header);
    }
}

/// Подставить `$upstream_cache_status` в отложенные add_header после
/// получения ответа proxy. Ошибка раскрытия/проверки значения — заголовок
/// опускается (как и для обычного bake_header).
pub(super) fn finish_deferred_headers(
    reply: &mut Arc<Reply>,
    deferred: &[DeferredHeader],
    req: &mut vars::Req<'_>,
) {
    let reply = Arc::make_mut(reply);
    for item in deferred {
        let Some(slot) = reply.headers.get_mut(item.index) else {
            continue;
        };
        match bake_header(&item.name, &item.value, item.always, req) {
            Some(header) => *slot = header,
            // apply_add_headers пропускает значения с NUL.
            None => slot.value = vars::Template::literal("\0"),
        }
    }
}

pub(super) fn bake_header(
    name: &str,
    value: &vars::Template,
    always: bool,
    req: &mut vars::Req<'_>,
) -> Option<AddHeader> {
    let text = req.expand(value).ok()?;
    if text.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
        return None;
    }
    if header::HeaderValue::from_str(&text).is_err() {
        return None;
    }
    Some(AddHeader {
        name: name.to_string(),
        value: vars::Template::literal(text),
        always,
    })
}

/// Percent-encode a decoded URI path for a request-target. Leaves `/` and
/// RFC 3986 path characters untouched; encodes `%`, `?`, `#`, whitespace,
/// controls and non-ASCII bytes so they cannot become delimiters.
pub(crate) fn encode_path(path: &str) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(path.len());
    for &byte in path.as_bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(
                byte,
                b'-' | b'.'
                    | b'_'
                    | b'~'
                    | b'!'
                    | b'$'
                    | b'&'
                    | b'\''
                    | b'('
                    | b')'
                    | b'*'
                    | b'+'
                    | b','
                    | b';'
                    | b'='
                    | b':'
                    | b'@'
                    | b'/'
            )
        {
            out.push(byte as char);
        } else {
            out.push('%');
            out.push(HEX[(byte >> 4) as usize] as char);
            out.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    out
}

pub(super) fn retarget(
    mut request: Request<Incoming>,
    path: &str,
    args: &str,
) -> Result<Request<Incoming>, Response<RespBody>> {
    let path = encode_path(path);
    let next = if args.is_empty() {
        path
    } else {
        format!("{path}?{args}")
    };
    let Ok(uri) = next.parse() else {
        return Err(text_response(StatusCode::BAD_REQUEST));
    };
    *request.uri_mut() = uri;
    Ok(request)
}

pub(super) fn host_name(headers: &HeaderMap) -> Option<String> {
    let value = headers.get(header::HOST)?.to_str().ok()?;
    let name = if let Some(rest) = value.strip_prefix('[') {
        rest.split_once(']')?.0
    } else {
        value.split_once(':').map(|(host, _)| host).unwrap_or(value)
    };
    if name.is_empty() {
        return None;
    }
    Some(name.to_ascii_lowercase())
}

pub(super) fn select_site<'a>(sites: &'a [Site], host: Option<&str>) -> Option<&'a Site> {
    if let Some(host) = host {
        if let Some(site) = sites
            .iter()
            .find(|site| site.names.iter().any(|name| name == host))
        {
            return Some(site);
        }
    }
    sites.iter().find(|site| site.default)
}

pub(super) fn proxy_cache_key(
    proxy: &crate::proxy::Proxy,
    req: &mut vars::Req<'_>,
) -> Option<String> {
    proxy.cache.as_ref()?;
    req.bind("proxy_host", proxy.host_label.clone());
    req.expand(&proxy.cache_key).ok()
}

/// Условие `proxy_cache_bypass`/`proxy_no_cache`: истинно, если хотя бы один
/// аргумент после раскрытия request-time переменных непуст и не равен "0".
/// Вычисляется один раз перед походом в upstream (снимок на запрос).
pub(super) fn cache_predicate(
    proxy: &crate::proxy::Proxy,
    conditions: &[vars::Template],
    req: &mut vars::Req<'_>,
) -> bool {
    if proxy.cache.is_none() {
        return false;
    }
    conditions.iter().any(
        |condition| matches!(req.expand(condition), Ok(value) if !value.is_empty() && value != "0"),
    )
}

pub(super) fn mirror_dest(
    proxy: &crate::proxy::Proxy,
    locations: &[Location],
    req: &mut vars::Req<'_>,
    authorized: bool,
) -> Option<crate::proxy::MirrorDest> {
    let spec = proxy.mirror.as_ref()?;
    let path = spec.uri.split('?').next().unwrap_or("/").to_string();
    let location = select_location(locations, &path)?;
    let target = location.proxy.clone()?;
    let raw = if spec.uri.contains('?') {
        spec.uri.clone()
    } else if req.args.is_empty() {
        path.clone()
    } else {
        format!("{path}?{}", req.args)
    };
    let saved_uri = req.uri.clone();
    let saved_request = req.request_uri.clone();
    req.uri = path.clone();
    req.request_uri = raw.clone();
    let cache_key = if authorized || target.cache.is_none() {
        None
    } else {
        req.bind("proxy_host", target.host_label.clone());
        req.expand(&target.cache_key).ok()
    };
    let cache_bypass = if authorized || target.cache.is_none() {
        false
    } else {
        cache_predicate(&target, &target.cache_bypass, req)
    };
    let cache_no_cache = if authorized || target.cache.is_none() {
        false
    } else {
        cache_predicate(&target, &target.cache_no_cache, req)
    };
    // Шаблоны заголовков/метода/тела зеркала раскрываются в контексте URI
    // зеркального подзапроса (`$uri` уже подменён выше). Ошибка раскрытия
    // пропускает зеркало, но не основной ответ.
    let target = match target.resolve_bind_with_req(req) {
        Ok(Some(resolved)) => *resolved,
        Ok(None) => target,
        Err(()) => {
            req.uri = saved_uri;
            req.request_uri = saved_request;
            return None;
        }
    };
    let target = match resolve_proxy_request(&target, req, false) {
        Ok(Some(resolved)) => resolved,
        Ok(None) => target,
        Err(()) => {
            req.uri = saved_uri;
            req.request_uri = saved_request;
            return None;
        }
    };
    req.uri = saved_uri;
    req.request_uri = saved_request;
    Some(crate::proxy::MirrorDest {
        kind: location.kind.clone(),
        proxy: target,
        slice: location.reply.slice,
        cache_key,
        cache_bypass,
        cache_no_cache,
        raw,
        path,
    })
}

/// Раскрыть шаблонные `proxy_set_header` / `proxy_method` / `proxy_set_body`
/// после access-фазы (включая `auth_request_set`). Legacy-значения
/// (`$proxy_host`, `$remote_addr`, `$http_*`, ...) остаются `HeaderVal` и
/// вычисляются в `proxy::protocol`. `Ok(None)` — раскрывать нечего.
pub(super) fn resolve_proxy_request(
    proxy: &crate::proxy::Proxy,
    req: &mut vars::Req<'_>,
    inject_otel: bool,
) -> Result<Option<crate::proxy::Proxy>, ()> {
    use crate::proxy::{HeaderVal, ProxyBody, ProxyMethod, SetHeader};
    let injection = if inject_otel {
        req.otel_injection()
    } else {
        None
    };
    let needs = matches!(proxy.method, Some(ProxyMethod::Template(_)))
        || matches!(proxy.set_body, Some(ProxyBody::Template(_)))
        || proxy.headers.iter().any(|set| set.template.is_some());
    if !needs && injection.is_none() {
        return Ok(None);
    }
    let mut resolved = proxy.clone();
    if let Some(ProxyMethod::Template(template)) = &resolved.method {
        let text = req.expand(template)?;
        let method = Method::from_bytes(text.as_bytes()).map_err(|_| ())?;
        resolved.method = Some(ProxyMethod::Literal(method));
    }
    if let Some(ProxyBody::Template(template)) = &resolved.set_body {
        let text = req.expand(template)?;
        resolved.set_body = Some(ProxyBody::Literal(Bytes::from(text)));
    }
    for set in &mut resolved.headers {
        if let Some(template) = &set.template {
            let text = req.expand(template)?;
            set.value = HeaderVal::Literal(text);
            set.template = None;
        }
    }
    if let Some(injection) = injection {
        // OTel добавляет свои заголовки последними (как nginx-otel после
        // proxy_set_header), поэтому они перекрывают статический конфиг.
        resolved.headers_custom = true;
        for (name, value) in injection.pairs() {
            resolved.headers.push(SetHeader {
                name,
                value: HeaderVal::Literal(value),
                template: None,
            });
        }
    }
    Ok(Some(resolved))
}

pub(crate) fn select_location<'a>(locations: &'a [Location], path: &str) -> Option<&'a Location> {
    let mut best_prefix: Option<(usize, bool, &Location)> = None;
    for location in locations {
        match &location.kind {
            LocationKind::Exact(exact) if exact == path => return Some(location),
            LocationKind::Prefix {
                path: prefix,
                skip_regex,
            } if prefix_matches(prefix, path) => {
                let replace = best_prefix
                    .map(|(len, _, _)| prefix.len() > len)
                    .unwrap_or(true);
                if replace {
                    best_prefix = Some((prefix.len(), *skip_regex, location));
                }
            }
            _ => {}
        }
    }
    if let Some((_, true, location)) = best_prefix {
        return Some(location);
    }
    for location in locations {
        if let LocationKind::Regex { compiled, .. } = &location.kind {
            if compiled.is_match(path) {
                return Some(location);
            }
        }
    }
    best_prefix.map(|(_, _, location)| location)
}

pub(super) fn prefix_matches(prefix: &str, path: &str) -> bool {
    if prefix == "/" {
        return path.starts_with('/');
    }
    if prefix.ends_with('/') {
        return path.starts_with(prefix);
    }
    path == prefix || (path.starts_with(prefix) && path.as_bytes().get(prefix.len()) == Some(&b'/'))
}
