use super::*;

pub(super) struct Screened {
    pub(super) client: std::net::IpAddr,
    pub(super) client_port: u16,
    pub(super) guard: SlotGuard,
    pub(super) stop: Option<(StatusCode, Option<String>)>,
    /// WWW-Authenticate из ответа auth-подзапроса (401), переносимый в
    /// итоговый ответ как в ngx_http_auth_request_module.
    pub(super) challenge: Vec<header::HeaderValue>,
}

pub(super) fn finish(
    response: Response<RespBody>,
    reply: Reply,
    proxied: bool,
    guard: SlotGuard,
    req: &vars::Req<'_>,
) -> Routed {
    Routed {
        response: hold_guard(response, guard),
        reply,
        proxied,
        auth_vars: req.auth_values(),
        otel: req.otel_state().is_active().then(|| {
            let mut state = req.otel_state().clone();
            state.final_uri = Some(req.uri.clone());
            state
        }),
    }
}

pub(super) fn deny_response(
    status: StatusCode,
    realm: Option<&str>,
    challenge: &[header::HeaderValue],
) -> Response<RespBody> {
    let mut response = text_response(status);
    if let Some(realm) = realm {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, access::www_authenticate(realm));
    }
    // auth_request при 401 переносит WWW-Authenticate из ответа (в том числе
    // upstream-заголовок) в основной ответ; заголовок не попадает в логи.
    for value in challenge {
        response
            .headers_mut()
            .append(header::WWW_AUTHENTICATE, value.clone());
    }
    response
}

pub(super) fn hold_guard(response: Response<RespBody>, guard: SlotGuard) -> Response<RespBody> {
    if guard.is_empty() {
        return response;
    }
    let (parts, body) = response.into_parts();
    let body = Held {
        inner: Box::pin(body),
        _guard: guard,
    }
    .boxed();
    Response::from_parts(parts, body)
}

pub(super) struct Held {
    pub(super) inner: Pin<Box<RespBody>>,
    pub(super) _guard: SlotGuard,
}

impl Body for Held {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        self.get_mut().inner.as_mut().poll_frame(cx)
    }
}

#[derive(Clone, Copy)]
pub(super) struct Gate<'a> {
    pub(super) sites: &'a [Site],
    pub(super) max_body: u64,
    pub(super) max_response_body: u64,
    pub(super) max_header: usize,
    pub(super) live: &'a extra::Live,
    pub(super) https: bool,
    pub(super) http_vars: &'a HttpVars,
}

/// Итоговое решение `access.check` (статический allowlist значений).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccessDecision {
    Allow,
    Deny,
    Challenge,
}

impl AccessDecision {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Deny => "deny",
            Self::Challenge => "challenge",
        }
    }
}

/// Причина итогового решения `access.check` (статический allowlist значений).
/// `satisfy` — только для агрегата `satisfy all|any` из нескольких проверок.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum AccessReason {
    IpRules,
    Basic,
    AuthRequest,
    LimitConn,
    LimitReq,
    Satisfy,
    None,
}

impl AccessReason {
    pub(super) fn as_str(self) -> &'static str {
        match self {
            Self::IpRules => "ip_rules",
            Self::Basic => "basic",
            Self::AuthRequest => "auth_request",
            Self::LimitConn => "limit_conn",
            Self::LimitReq => "limit_req",
            Self::Satisfy => "satisfy",
            Self::None => "none",
        }
    }
}

/// Отказ с причиной для `access.check`; наружу отдаются только статус и realm.
pub(super) struct Denial {
    pub(super) status: StatusCode,
    pub(super) realm: Option<String>,
    pub(super) challenge: Vec<header::HeaderValue>,
    pub(super) reason: AccessReason,
    pub(super) error_kind: Option<&'static str>,
}

pub(super) struct Satisfied {
    pub(super) stop: Option<Denial>,
    pub(super) reason: AccessReason,
    pub(super) error_kind: Option<&'static str>,
}

pub(super) struct ScreenOutcome {
    pub(super) screened: Screened,
    pub(super) reason: AccessReason,
    pub(super) error_kind: Option<&'static str>,
    pub(super) wait_ms: i64,
}

/// Проверка доступа location. Один `access.check` на вызов; лимиты и
/// `auth_request` — его дочерние фазы. При выключенной трассировке
/// `start_child` возвращает no-op, а IP и заголовки в атрибуты не попадают.
pub(super) async fn screen(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
) -> Screened {
    screen_with(access, peer, headers, gate, run_auth, None, true).await
}

/// Вариант для основного запроса: `auth_request_set` сохраняет значения в
/// его `Req`. Тесты доступа и вложенный auth-подзапрос передают `None`.
pub(super) async fn screen_req(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
    req: &mut vars::Req<'_>,
) -> Screened {
    screen_with(access, peer, headers, gate, run_auth, Some(req), true).await
}

/// Повторная access-проверка после внутреннего redirect из try_files/index:
/// auth/IP проверки выполняются заново, но limit_conn/limit_req уже списаны.
pub(super) async fn screen_req_uncharged(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    req: &mut vars::Req<'_>,
) -> Screened {
    screen_with(access, peer, headers, gate, true, Some(req), false).await
}

/// Как `screen`, но `charge_limits = false` не списывает limit_conn/limit_req
/// повторно: nginx учитывает их один раз на главный запрос, в том числе после
/// внутреннего redirect.
fn access_idle(access: &crate::access::Access) -> bool {
    access.rules.is_empty()
        && access.basic.is_none()
        && access.auth_request.is_none()
        && access.conn.is_empty()
        && access.req.is_empty()
}

fn idle_screen(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
) -> Screened {
    Screened {
        client: access::client_ip(peer.ip(), &access.real_ip, headers),
        client_port: access::client_port(peer, &access.real_ip),
        guard: SlotGuard::default(),
        stop: None,
        challenge: Vec::new(),
    }
}

pub(super) async fn screen_with(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
    req: Option<&mut vars::Req<'_>>,
    charge_limits: bool,
) -> Screened {
    if access_idle(access) {
        let mut span = trace::start_child("access.check", trace::SpanKind::Internal);
        let screened = idle_screen(access, peer, headers);
        if span.is_recording() {
            span.set_str("decision", AccessDecision::Allow.as_str());
            span.set_str("reason", AccessReason::None.as_str());
            span.set_i64("wait_ms", 0);
            span.set_str(
                "access.satisfy",
                match access.satisfy {
                    Satisfy::All => "all",
                    Satisfy::Any => "any",
                },
            );
        }
        span.finish();
        return screened;
    }
    let mut span = trace::start_child("access.check", trace::SpanKind::Internal);
    let context = span.context();
    let outcome = trace::in_context(
        context,
        Box::pin(screen_scoped(
            access,
            peer,
            headers,
            gate,
            run_auth,
            req,
            charge_limits,
        )),
    )
    .await;
    if span.is_recording() {
        let decision = match &outcome.screened.stop {
            None => AccessDecision::Allow,
            Some((StatusCode::UNAUTHORIZED, _)) => AccessDecision::Challenge,
            Some(_) => AccessDecision::Deny,
        };
        span.set_str("decision", decision.as_str());
        span.set_str("reason", outcome.reason.as_str());
        span.set_i64("wait_ms", outcome.wait_ms);
        if let Some((status, _)) = &outcome.screened.stop {
            span.set_i64("http.response.status_code", i64::from(status.as_u16()));
        }
        span.set_str(
            "access.satisfy",
            match access.satisfy {
                Satisfy::All => "all",
                Satisfy::Any => "any",
            },
        );
        if let Some(kind) = outcome.error_kind {
            span.record_error(kind);
        }
    }
    span.finish();
    outcome.screened
}

pub(super) async fn screen_scoped(
    access: &crate::access::Access,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    run_auth: bool,
    mut req: Option<&mut vars::Req<'_>>,
    charge_limits: bool,
) -> ScreenOutcome {
    let client = access::client_ip(peer.ip(), &access.real_ip, headers);
    let client_port = access::client_port(peer, &access.real_ip);
    if !charge_limits {
        let verdict = satisfy(access, client, headers, peer, gate, run_auth, req).await;
        let (stop, challenge) = match verdict.stop {
            Some(denial) => (Some((denial.status, denial.realm)), denial.challenge),
            None => (None, Vec::new()),
        };
        return ScreenOutcome {
            screened: Screened {
                client,
                client_port,
                guard: SlotGuard::default(),
                stop,
                challenge,
            },
            reason: verdict.reason,
            error_kind: verdict.error_kind,
            wait_ms: 0,
        };
    }

    let mut limit_conn = (!access.conn.is_empty())
        .then(|| trace::start_child("access.limit_conn", trace::SpanKind::Internal));
    // Ключи зон вычисляются по шаблону для каждого соединения; пустой
    // ключ (например, переменная ещё не установлена) пропускается внутри
    // acquire_conn.
    let mut conn_keys = Vec::with_capacity(access.conn.len());
    for limit in &access.conn {
        let key = match req.as_mut() {
            Some(req) => req.expand(&limit.zone.key).unwrap_or_default(),
            None => client.to_string(),
        };
        conn_keys.push(key);
    }
    let acquired = access::acquire_conn(access, client, &conn_keys);
    if let Some(mut span) = limit_conn.take() {
        if span.is_recording() {
            span.set_bool("acquired", acquired.is_ok());
            span.set_i64("wait_ms", 0);
            span.set_i64(
                "limit.zones",
                i64::try_from(access.conn.len()).unwrap_or(i64::MAX),
            );
            if let [only] = access.conn.as_slice() {
                span.set_i64("limit.max", i64::try_from(only.limit).unwrap_or(i64::MAX));
                span.set_i64(
                    "limit.declared",
                    i64::try_from(only.zone.declared()).unwrap_or(i64::MAX),
                );
                // Снимок после acquire_conn: allow включает слот этого запроса,
                // deny — сколько слотов уже занято. Ключ не пишется.
                span.set_i64(
                    "limit.active",
                    i64::try_from(only.zone.active(&conn_keys[0])).unwrap_or(i64::MAX),
                );
                span.set_str("limit.key_kind", only.zone.key_kind());
            }
            span.set_bool("limit.dry_run", access.conn_dry_run);
            if acquired.is_err() {
                span.set_i64("http.response.status_code", i64::from(access.conn_status));
                span.record_error("limit");
            }
        }
        span.finish();
    }
    let guard = match acquired {
        Ok(guard) => guard,
        Err(()) => {
            return ScreenOutcome {
                screened: Screened {
                    client,
                    client_port,
                    guard: SlotGuard::default(),
                    stop: Some((status_code(access.conn_status), None)),
                    challenge: Vec::new(),
                },
                reason: AccessReason::LimitConn,
                error_kind: Some("limit"),
                wait_ms: 0,
            };
        }
    };

    let mut limit_req = (!access.req.is_empty())
        .then(|| trace::start_child("access.limit_req", trace::SpanKind::Internal));
    let mut req_keys = Vec::with_capacity(access.req.len());
    for limit in &access.req {
        let key = match req.as_mut() {
            Some(req) => req.expand(&limit.zone.key).unwrap_or_default(),
            None => client.to_string(),
        };
        req_keys.push(key);
    }
    let charged = access::charge_req(access, client, &req_keys);
    if let Some(span) = limit_req.as_mut() {
        if span.is_recording() {
            span.set_i64(
                "limit.zones",
                i64::try_from(access.req.len()).unwrap_or(i64::MAX),
            );
            if let [only] = access.req.as_slice() {
                span.set_i64("limit.burst", i64::from(only.burst));
                span.set_bool("limit.nodelay", only.nodelay);
                span.set_i64(
                    "limit.declared",
                    i64::try_from(only.zone.declared()).unwrap_or(i64::MAX),
                );
                span.set_i64("limit.rate", only.zone.rate());
                span.set_str("limit.key_kind", only.zone.key_kind());
            }
            span.set_bool("limit.dry_run", access.req_dry_run);
        }
    }
    let waits = match charged {
        Ok(waits) => waits,
        Err(()) => {
            if let Some(mut span) = limit_req.take() {
                if span.is_recording() {
                    span.set_bool("allowed", false);
                    span.set_bool("delayed", false);
                    span.set_bool("excess", true);
                    span.set_i64("wait_ms", 0);
                    span.set_i64("http.response.status_code", i64::from(access.req_status));
                    span.record_error("limit");
                }
                span.finish();
            }
            return ScreenOutcome {
                screened: Screened {
                    client,
                    client_port,
                    guard,
                    stop: Some((status_code(access.req_status), None)),
                    challenge: Vec::new(),
                },
                reason: AccessReason::LimitReq,
                error_kind: Some("limit"),
                wait_ms: 0,
            };
        }
    };
    // nginx при нескольких зонах ждёт наибольшую паузу, а не их сумму.
    let longest = waits.iter().copied().max();
    let wait_ms = longest
        .map(|pause| i64::try_from(pause.as_millis()).unwrap_or(i64::MAX))
        .unwrap_or(0);
    let delayed = !waits.is_empty();
    if let Some(span) = limit_req.as_mut() {
        if span.is_recording() {
            span.set_bool("allowed", true);
            span.set_bool("delayed", delayed);
            span.set_bool("excess", false);
            span.set_i64("wait_ms", wait_ms);
        }
    }
    if let Some(pause) = longest {
        tokio::time::sleep(pause).await;
    }
    if let Some(span) = limit_req.take() {
        span.finish();
    }

    let verdict = satisfy(access, client, headers, peer, gate, run_auth, req).await;
    let (stop, challenge) = match verdict.stop {
        Some(denial) => (Some((denial.status, denial.realm)), denial.challenge),
        None => (None, Vec::new()),
    };
    ScreenOutcome {
        screened: Screened {
            client,
            client_port,
            guard,
            stop,
            challenge,
        },
        reason: verdict.reason,
        error_kind: verdict.error_kind,
        wait_ms,
    }
}

pub(super) fn status_code(value: u16) -> StatusCode {
    StatusCode::from_u16(value).unwrap_or(StatusCode::SERVICE_UNAVAILABLE)
}

pub(super) enum Check {
    Off,
    Pass,
    Deny(StatusCode, Option<String>, Vec<header::HeaderValue>),
}

pub(super) async fn satisfy(
    access: &crate::access::Access,
    client: std::net::IpAddr,
    headers: &HeaderMap,
    peer: SocketAddr,
    gate: Gate<'_>,
    run_auth: bool,
    req: Option<&mut vars::Req<'_>>,
) -> Satisfied {
    let mut denial: Option<Denial> = None;
    let mut effective = 0u32;
    let mut last_reason = AccessReason::None;

    let rules = match access::rules_allow(&access.rules, client) {
        None => Check::Off,
        Some(true) => Check::Pass,
        Some(false) => Check::Deny(StatusCode::FORBIDDEN, None, Vec::new()),
    };
    if !matches!(rules, Check::Off) {
        effective = effective.saturating_add(1);
        last_reason = AccessReason::IpRules;
    }
    if let Some(stop) = fold(
        access.satisfy,
        &mut denial,
        rules,
        AccessReason::IpRules,
        None,
    ) {
        return Satisfied {
            stop,
            reason: AccessReason::IpRules,
            error_kind: None,
        };
    }

    let basic = match &access.basic {
        None => Check::Off,
        Some(auth) if access::basic_ok(auth, headers) => Check::Pass,
        Some(auth) => Check::Deny(
            StatusCode::UNAUTHORIZED,
            Some(auth.realm.clone()),
            Vec::new(),
        ),
    };
    if !matches!(basic, Check::Off) {
        effective = effective.saturating_add(1);
        last_reason = AccessReason::Basic;
    }
    if let Some(stop) = fold(
        access.satisfy,
        &mut denial,
        basic,
        AccessReason::Basic,
        None,
    ) {
        return Satisfied {
            stop,
            reason: AccessReason::Basic,
            error_kind: None,
        };
    }

    let mut sub_error = None;
    let sub = if !run_auth {
        Check::Off
    } else if let Some(uri) = &access.auth_request {
        let mut auth = trace::start_child("access.auth_request", trace::SpanKind::Client);
        let result = {
            let _permit = crate::extra::auth_permit().await;
            trace::in_context(
                auth.context(),
                Box::pin(auth_sub(uri, peer, headers, gate, req.as_deref())),
            )
            .await
        };
        let status = result.status;
        // nginx вычисляет auth_request_set после завершения подзапроса, но до
        // проверки его статуса: поэтому 2xx/401/403 и даже ошибки upstream
        // успевают сохранить значения (включая заголовки deny-ответа).
        let mut set_error = false;
        if let Some(main) = req {
            if !access.auth_request_sets.is_empty() {
                let path = uri.split('?').next().unwrap_or("/");
                let decoded = percent_decode(path).unwrap_or_else(|_| path.to_string());
                if main
                    .apply_auth_sets(
                        &access.auth_request_sets,
                        &decoded,
                        sub_headers(headers),
                        &result.headers,
                        status,
                        result.upstream,
                    )
                    .is_err()
                {
                    set_error = true;
                }
            }
        }
        let challenge: Vec<header::HeaderValue> = if status == 401 {
            result
                .headers
                .get_all(header::WWW_AUTHENTICATE)
                .iter()
                .cloned()
                .collect()
        } else {
            Vec::new()
        };
        let (check, error_kind) = if set_error {
            (
                Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                Some("set"),
            )
        } else {
            match status {
                200..300 => (Check::Pass, None),
                401 => (Check::Deny(StatusCode::UNAUTHORIZED, None, challenge), None),
                403 => (Check::Deny(StatusCode::FORBIDDEN, None, Vec::new()), None),
                504 => (
                    Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                    Some("timeout"),
                ),
                502 => (
                    Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                    Some("connect"),
                ),
                _ => (
                    Check::Deny(StatusCode::INTERNAL_SERVER_ERROR, None, Vec::new()),
                    Some("status"),
                ),
            }
        };
        if auth.is_recording() {
            auth.set_i64("http.response.status_code", i64::from(status));
            if let Some(kind) = error_kind {
                auth.record_error(kind);
            }
        }
        if error_kind.is_some() {
            auth.finish_with("error");
        } else {
            auth.finish_with("complete");
        }
        sub_error = error_kind;
        check
    } else {
        Check::Off
    };
    if !matches!(sub, Check::Off) {
        effective = effective.saturating_add(1);
        last_reason = AccessReason::AuthRequest;
    }
    if let Some(stop) = fold(
        access.satisfy,
        &mut denial,
        sub,
        AccessReason::AuthRequest,
        sub_error,
    ) {
        return Satisfied {
            stop,
            reason: AccessReason::AuthRequest,
            error_kind: sub_error,
        };
    }

    let error_kind = denial.as_ref().and_then(|denial| denial.error_kind);
    let reason = match effective {
        0 => AccessReason::None,
        1 => last_reason,
        _ => AccessReason::Satisfy,
    };
    Satisfied {
        stop: denial,
        reason,
        error_kind,
    }
}

pub(super) fn fold(
    satisfy: Satisfy,
    denial: &mut Option<Denial>,
    check: Check,
    reason: AccessReason,
    error_kind: Option<&'static str>,
) -> Option<Option<Denial>> {
    match check {
        Check::Off => None,
        Check::Pass => match satisfy {
            Satisfy::Any => Some(None),
            Satisfy::All => None,
        },
        Check::Deny(status, realm, challenge) => match satisfy {
            Satisfy::All => Some(Some(Denial {
                status,
                realm,
                challenge,
                reason,
                error_kind,
            })),
            Satisfy::Any => {
                *denial = Some(prefer_unauthorized(
                    denial.take(),
                    Denial {
                        status,
                        realm,
                        challenge,
                        reason,
                        error_kind,
                    },
                ));
                None
            }
        },
    }
}

pub(super) fn prefer_unauthorized(previous: Option<Denial>, current: Denial) -> Denial {
    let Denial {
        status,
        realm,
        challenge,
        reason,
        error_kind,
    } = current;
    match previous {
        Some(mut old) if old.status == StatusCode::UNAUTHORIZED => {
            if old.realm.is_none() && realm.is_some() {
                old.realm = realm;
                old.reason = reason;
                old.error_kind = error_kind;
            }
            old.challenge.extend(challenge);
            old
        }
        _ => Denial {
            status,
            realm,
            challenge,
            reason,
            error_kind,
        },
    }
}

/// Что нужно `auth_request_set` после завершения auth-подзапроса: статус и
/// заголовки его ответа. `upstream` различает ответ proxy-локации (для
/// `$upstream_http_*`/`$upstream_status`) и локальный ответ.
pub(super) struct AuthResult {
    pub(super) status: u16,
    pub(super) headers: HeaderMap,
    pub(super) upstream: bool,
}

impl AuthResult {
    pub(super) fn plain(status: u16) -> Self {
        Self {
            status,
            headers: HeaderMap::new(),
            upstream: false,
        }
    }
}

pub(super) async fn auth_sub(
    uri: &str,
    peer: SocketAddr,
    headers: &HeaderMap,
    gate: Gate<'_>,
    parent: Option<&vars::Req<'_>>,
) -> AuthResult {
    let path = uri.split('?').next().unwrap_or("/");
    let decoded = match percent_decode(path) {
        Ok(path) if !path.as_bytes().contains(&0) => path,
        _ => return AuthResult::plain(400),
    };
    let host = host_name(headers);
    let Some(site) = select_site(gate.sites, host.as_deref()) else {
        return AuthResult::plain(404);
    };
    if site.redirect.is_some() {
        return AuthResult::plain(404);
    }
    let Some(location) = select_location(&site.locations, &decoded) else {
        return AuthResult::plain(404);
    };
    // auth_request — внутренний подзапрос; он всегда идёт методом GET и, как
    // в nginx, вправе попасть в internal-location. Для GET действует
    // limit_except-политика этого location.
    let effective_access = location.access.for_method(Method::GET.as_str());
    let screened = Box::pin(screen(&effective_access, peer, headers, gate, false)).await;
    if let Some((status, realm)) = &screened.stop {
        let response = deny_response(*status, realm.as_deref(), &screened.challenge);
        return AuthResult {
            status: status.as_u16(),
            headers: response.headers().clone(),
            upstream: false,
        };
    }
    let client_peer = SocketAddr::new(screened.client, screened.client_port);
    let resolved_bind;
    let proxy = if let Some(proxy) = &location.proxy {
        match resolve_auth_bind(
            proxy,
            location,
            uri,
            &decoded,
            headers,
            gate,
            site,
            parent,
            screened.client,
            screened.client_port,
        ) {
            Ok(Some(resolved)) => {
                resolved_bind = resolved;
                Some(resolved_bind.as_ref())
            }
            Ok(None) => Some(proxy),
            Err(()) => {
                return AuthResult {
                    status: 502,
                    headers: HeaderMap::new(),
                    upstream: true,
                };
            }
        }
    } else {
        None
    };
    let headers = sub_headers(headers);
    let upstream = location.proxy.is_some();
    let response = if let Some(proxy) = proxy {
        // Box: drive апстрима auth_request в debug держит крупный кадр
        // вместе с auth_sub и разрешённым Proxy.
        Box::pin(crate::proxy::forward_empty(
            Method::GET,
            uri,
            headers.clone(),
            &location.kind,
            proxy,
            crate::proxy::Ctx {
                peer: client_peer,
                max_body: gate.max_body,
                max_header: gate.max_header,
                client_body: location.reply.client_body.clone(),
                cache_key: None,
                request_headers: headers.clone(),
                mirror_hop: true,
                slice: location.reply.slice,
                cache_bypass: false,
                cache_no_cache: false,
                https: gate.https,
                server_name: String::new(),
                server_addr: String::new(),
                server_port: 0,
                request_id: String::new(),
                cache_refresh: false,
            },
            &decoded,
        ))
        .await
    } else {
        sub_file(
            location,
            &decoded,
            &headers,
            gate.https,
            gate.live,
            gate.max_response_body,
        )
        .await
    };
    let status = response.status().as_u16();
    let headers = response.headers().clone();
    drop(response);
    drop(screened.guard);
    AuthResult {
        status,
        headers,
        upstream,
    }
}

/// Expand a variable `proxy_bind` on the auth location with a request
/// variable set: client address, auth URI/args, headers, `HttpVars`, auth
/// `set`, and parent assigned values when the parent `Req` is present.
#[allow(clippy::too_many_arguments)]
pub(super) fn resolve_auth_bind(
    proxy: &crate::proxy::Proxy,
    location: &Location,
    uri: &str,
    decoded: &str,
    headers: &HeaderMap,
    gate: Gate<'_>,
    site: &Site,
    parent: Option<&vars::Req<'_>>,
    client: std::net::IpAddr,
    client_port: u16,
) -> Result<Option<Box<crate::proxy::Proxy>>, ()> {
    if !matches!(proxy.bind, Some(crate::proxy::ProxyBindSpec::Variable(_))) {
        return Ok(None);
    }
    let mut req = Box::new(auth_bind_req(
        uri,
        decoded,
        headers,
        gate,
        site,
        parent,
        client,
        client_port,
    ));
    if !location.script.is_empty()
        && matches!(
            vars::run_ops(&location.script, &mut req, location.rewrite_log),
            Effect::BadRequest
        )
    {
        return Err(());
    }
    proxy.resolve_bind_with_req(&mut req)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn auth_bind_req<'a>(
    uri: &str,
    decoded: &str,
    headers: &HeaderMap,
    gate: Gate<'a>,
    site: &Site,
    parent: Option<&vars::Req<'_>>,
    client: std::net::IpAddr,
    client_port: u16,
) -> vars::Req<'a> {
    let args = uri
        .split_once('?')
        .map(|(_, query)| query.to_string())
        .unwrap_or_default();
    let mut req = if let Some(parent) = parent {
        let mut req = vars::Req::from_parts(
            vars::Parts {
                uri: decoded.to_string(),
                args,
                request_uri: uri.to_string(),
                host: parent.host.clone(),
                remote_addr: parent.remote_addr.clone(),
                scheme: parent.scheme.clone(),
                method: Method::GET.as_str().to_string(),
                server_name: parent.server_name.clone(),
                content_length: String::new(),
                protocol: parent.protocol.clone(),
                remote_port: parent.remote_port.clone(),
                server_addr: parent.server_addr.clone(),
                server_port: parent.server_port.clone(),
                https: parent.https,
                request_id: parent.request_id.clone(),
                request_length: parent.request_length,
            },
            headers.clone(),
            gate.http_vars,
        );
        req.inherit_assigned(parent);
        req
    } else {
        let host = host_name(headers).unwrap_or_default();
        let server_name = if site.names.iter().any(|name| name == &host) {
            host.clone()
        } else {
            site.names.first().cloned().unwrap_or_default()
        };
        vars::Req::from_parts(
            vars::Parts {
                uri: decoded.to_string(),
                args,
                request_uri: uri.to_string(),
                host,
                remote_addr: client.to_string(),
                scheme: if gate.https { "https" } else { "http" }.to_string(),
                method: Method::GET.as_str().to_string(),
                server_name,
                content_length: String::new(),
                protocol: "HTTP/1.1".to_string(),
                remote_port: client_port.to_string(),
                server_addr: String::new(),
                server_port: "0".to_string(),
                https: gate.https,
                request_id: String::new(),
                request_length: 0,
            },
            headers.clone(),
            gate.http_vars,
        )
    };
    req.internal_request = true;
    req
}

pub(super) fn sub_headers(headers: &HeaderMap) -> HeaderMap {
    let mut out = HeaderMap::new();
    for (name, value) in headers.iter() {
        if name == header::CONTENT_LENGTH
            || name == header::TRANSFER_ENCODING
            || name == header::CONNECTION
            || name == header::EXPECT
        {
            continue;
        }
        out.append(name.clone(), value.clone());
    }
    out
}

pub(super) async fn sub_file(
    location: &Location,
    decoded: &str,
    headers: &HeaderMap,
    https: bool,
    live: &extra::Live,
    max_body: u64,
) -> Response<RespBody> {
    let xslt_values = extra::xslt_values(&location.extra, None);
    static_answer(
        location,
        decoded,
        FileRead {
            head: false,
            query: None,
            max_body,
            xslt: &xslt_values,
        },
        headers,
        https,
        live,
        &location.reply,
    )
    .await
}

pub(super) fn plain(response: Response<RespBody>, reply: Reply, proxied: bool) -> Routed {
    Routed {
        response,
        reply,
        proxied,
        auth_vars: HashMap::new(),
        otel: None,
    }
}

pub(super) fn method_not_allowed() -> Response<RespBody> {
    method_denied(extra::DavMethods::default())
}

pub(super) fn method_denied(dav: extra::DavMethods) -> Response<RespBody> {
    let mut response = text_response(StatusCode::METHOD_NOT_ALLOWED);
    if let Ok(value) = header::HeaderValue::from_str(&dav.allow_header()) {
        response.headers_mut().insert(header::ALLOW, value);
    }
    response
}
