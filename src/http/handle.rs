use super::http3_conn::H3Body;
use super::*;

pub(super) struct Pace {
    pub(super) epoch: AtomicU64,
    pub(super) idle_ms: AtomicU64,
}

pub(super) struct Call<'a> {
    pub(super) request_id: u64,
    pub(super) peer: SocketAddr,
    pub(super) local: SocketAddr,
    pub(super) sites: &'a [Site],
    pub(super) challenges: &'a crate::acme::ChallengeBoard,
    pub(super) acme_on: bool,
    pub(super) max_body: u64,
    pub(super) max_response_body: u64,
    pub(super) read_timeout: Duration,
    pub(super) max_header: usize,
    pub(super) request_number: u32,
    pub(super) pace: &'a Pace,
    pub(super) https: bool,
    pub(super) http_vars: &'a Arc<HttpVars>,
    pub(super) max_field: usize,
    pub(super) h2_idle_ms: u64,
    pub(super) alt_svc: Option<header::HeaderValue>,
    pub(super) live: &'a extra::Live,
    pub(super) tls_parent: Option<trace::TraceContext>,
}

pub(super) async fn handle(request: Request<Incoming>, call: Call<'_>) -> Response<RespBody> {
    let root = start_http_root(
        &request,
        call.request_id,
        call.peer,
        call.https,
        protocol_version(request.version()),
        call.tls_parent.clone(),
    );
    let context = root.context();
    let error_log = reply_for(request.headers(), call.sites, request.uri().path())
        .error_log
        .clone();
    let (response, mut fields) = extra::scope_uid(trace::in_context(
        context,
        crate::config::with_request_error_log(
            error_log,
            // Box: handle уже на куче, но опрос handle_inner всё ещё держит
            // крупный кадр маршрута и auth_request на стеке debug-сборки.
            Box::pin(handle_inner(request, call)),
        ),
    ))
    .await;
    fields.trace_root = Some(root);
    access_logged(response, fields)
}

pub(super) async fn handle_inner(
    mut request: Request<Incoming>,
    call: Call<'_>,
) -> (Response<RespBody>, AccessFields) {
    let Call {
        request_id,
        peer,
        local,
        sites,
        challenges,
        acme_on,
        max_body,
        max_response_body,
        read_timeout,
        max_header,
        request_number,
        pace,
        https,
        http_vars,
        max_field,
        h2_idle_ms,
        alt_svc,
        live,
        tls_parent: _,
    } = call;
    let started = Instant::now();
    let method = request.method().clone();
    let version = request.version();
    let path = request.uri().path().to_string();
    let target = request
        .uri()
        .path_and_query()
        .map(|value| value.as_str().to_string())
        .unwrap_or_else(|| path.clone());
    // `underscores_in_headers`/`ignore_invalid_headers` — http/server-уровень,
    // поэтому фильтруем заголовки после выбора виртуального сервера по Host.
    let header_core = select_site(sites, host_name(request.headers()).as_deref())
        .map(|site| site.reply.core.clone())
        .unwrap_or_default();
    let ambiguous_request = request.headers().get_all(header::HOST).iter().count() > 1
        || request
            .headers()
            .get_all(header::CONTENT_LENGTH)
            .iter()
            .count()
            > 1
        || (request.headers().contains_key(header::CONTENT_LENGTH)
            && request.headers().contains_key(header::TRANSFER_ENCODING));
    let invalid_headers = sanitize_headers(request.headers_mut(), &header_core);
    let ask = Ask {
        method: method.clone(),
        uri: request.uri().clone(),
        headers: request.headers().clone(),
    };
    let headers = &ask.headers;
    let mut limits = trace::start_child("http.limits", trace::SpanKind::Internal);
    if limits.is_recording() {
        limits.set_i64(
            "limit.max_body",
            i64::try_from(max_body).unwrap_or(i64::MAX),
        );
        limits.set_i64(
            "limit.max_header",
            i64::try_from(max_header).unwrap_or(i64::MAX),
        );
        limits.set_i64(
            "limit.max_field",
            i64::try_from(max_field).unwrap_or(i64::MAX),
        );
    }
    let field_limited = max_field > 0 && field_over(request.headers(), request.uri(), max_field);
    let status_limited = if field_limited {
        None
    } else {
        check_limits(request.headers(), max_body).err()
    };
    if field_limited || status_limited.is_some() {
        let status = if field_limited {
            StatusCode::BAD_REQUEST
        } else {
            status_limited.unwrap_or(StatusCode::BAD_REQUEST)
        };
        if limits.is_recording() {
            limits.set_i64("http.response.status_code", i64::from(status.as_u16()));
            limits.set_str(
                "limit.reason",
                if field_limited {
                    "field"
                } else {
                    "content_length"
                }
                .to_string(),
            );
        }
        limits.record_error("limit");
    }
    limits.finish();
    let routed = if ambiguous_request || field_limited {
        drop(request);
        Routed {
            response: text_response(StatusCode::BAD_REQUEST),
            reply: reply_for(headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else if let Some(status) = status_limited {
        Routed {
            response: text_response(status),
            reply: reply_for(headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else if invalid_headers {
        drop(request);
        Routed {
            response: text_response(StatusCode::BAD_REQUEST),
            reply: reply_for(headers, sites, &path),
            proxied: false,
            auth_vars: HashMap::new(),
            otel: None,
        }
    } else {
        let mut carried = Some(request);
        let mut routed = match acme_challenge_lookup(challenges, &method, &path) {
            Some(body) => Routed {
                response: challenge_response(&method, body),
                reply: reply_for(headers, sites, &path),
                proxied: false,
                auth_vars: HashMap::new(),
                otel: None,
            },
            None if acme_on && path.starts_with("/.well-known/acme-challenge/") => Routed {
                response: text_response(StatusCode::NOT_FOUND),
                reply: reply_for(headers, sites, &path),
                proxied: false,
                auth_vars: HashMap::new(),
                otel: None,
            },
            None => {
                // Box: future route с Req, location и auth_request в debug
                // больше стека рабочего потока, даже если handle уже упакован.
                Box::pin(route(
                    &ask,
                    &mut carried,
                    Scope {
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
                        files_only: false,
                        h3_body: H3Body::Buffered(Bytes::new()),
                        live,
                    },
                ))
                .await
            }
        };
        // Тело, которое content-обработчик (или ACME) не взял (static/return/
        // error/method_not_allowed) всё равно дочитывается с проверкой лимита:
        // h1 chunked не имеет Content-Length, поэтому проверка заголовков выше
        // его не ловит. Для Expect: 100-continue hyper отправит 100 при первом
        // опросе тела (т.е. только когда мы действительно начинаем его читать);
        // при уже слишком большом Content-Length 413 отдаётся до чтения и без
        // 100 Continue.
        if let Some(pending) = carried.take() {
            // Объявленный Content-Length уже проверен выше; если он в лимите,
            // тело можно не ждать (nginx-поведение для deny/static/return:
            // ответ не зависит от неотправленного тела). Без Content-Length
            // (chunked HTTP/1.x или DATA HTTP/2) размер известен только при
            // чтении — дочитываем.
            if !pending.headers().contains_key(header::CONTENT_LENGTH) {
                match crate::client_body::drain(pending.into_body(), max_body, read_timeout).await {
                    Ok(_) => {}
                    Err(error) => {
                        let status = match error {
                            crate::client_body::BodyError::Limit => StatusCode::PAYLOAD_TOO_LARGE,
                            crate::client_body::BodyError::Timeout => StatusCode::REQUEST_TIMEOUT,
                            crate::client_body::BodyError::Io => StatusCode::BAD_REQUEST,
                            crate::client_body::BodyError::Storage => {
                                StatusCode::INTERNAL_SERVER_ERROR
                            }
                        };
                        routed = Routed {
                            response: text_response(status),
                            reply: routed.reply,
                            proxied: false,
                            auth_vars: routed.auth_vars,
                            otel: routed.otel,
                        };
                    }
                }
            }
        }
        routed
    };
    let reply = routed.reply;
    let cache_status = routed
        .response
        .extensions()
        .get::<crate::proxy::CacheStatus>()
        .copied();
    let mut response = reply::polish(
        routed.response,
        &OutMeta {
            method: &method,
            version,
            headers,
            proxied: routed.proxied,
        },
        &reply,
        max_response_body,
    )
    .await;
    finalize_core_response(&mut response, &reply, headers, https, local, sites);
    if let Some(value) = alt_svc {
        response
            .headers_mut()
            .insert(header::HeaderName::from_static("alt-svc"), value);
    }
    response = prepare_h1_trailers(response, &reply, &method, version, max_response_body).await;
    if !reply.core.chunked_transfer_encoding && version == Version::HTTP_11 {
        response = disable_chunked_framing(response, &method, max_response_body).await;
    }
    apply_connection(&mut response, headers, version, &reply, request_number);
    let idle_ms = if version == Version::HTTP_2 && h2_idle_ms > 0 {
        h2_idle_ms
    } else {
        u64::try_from(reply.keepalive_timeout.as_millis()).unwrap_or(75_000)
    };
    pace.idle_ms.store(idle_ms, Ordering::Relaxed);
    pace.epoch.fetch_add(1, Ordering::Relaxed);
    let status = response.status().as_u16();
    let static_stream = take_static_stream(&mut response);
    live.response(status);
    let access_logs = reply.access_logs.clone();
    let otel_log_used = access_logs.iter().any(|sink| {
        sink.format.template.mentions_prefix("otel_")
            || sink
                .condition
                .as_ref()
                .is_some_and(|condition| condition.mentions_prefix("otel_"))
    });
    let log = (!access_logs.is_empty()).then(|| {
        build_log_snapshot(LogContext {
            request_id,
            peer,
            local,
            https,
            method: &method,
            version,
            target: &target,
            path: &path,
            headers,
            sent_headers: response.headers(),
            sites,
            http_vars,
            cache_status,
            auth_vars: &routed.auth_vars,
            otel: routed.otel.as_ref(),
            otel_log_used,
        })
    });
    let span = note_span(
        Noted {
            sites,
            http_vars,
            headers,
            peer,
            local,
            request_id,
            version,
            https,
            method: &method,
            path: &path,
            status,
            sent_headers: response.headers(),
            started,
        },
        routed.otel.as_ref(),
    );
    // Access-лог и OTel-спан пишутся из обёртки тела после его завершения или Drop.
    // Обычный путь переезжает в обёртку без копии, ACME-токен — статический префикс.
    let fields = AccessFields {
        request_id,
        peer,
        method,
        path: AccessPath::new(path),
        status,
        started,
        span,
        trace_root: None,
        static_stream,
        access_logs,
        log,
    };
    (response, fields)
}
