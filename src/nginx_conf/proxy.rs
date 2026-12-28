use super::*;

#[derive(Clone)]
pub(super) struct ProxyDraft {
    pub(super) headers: Vec<SetHeader>,
    pub(super) headers_local: bool,
    pub(super) hide: Vec<String>,
    /// `proxy_hide_header` текущего уровня (первый на уровне заменяет
    /// унаследованный список, как `ngx_conf_set_str_array_slot`).
    pub(super) hide_local: bool,
    /// `proxy_pass_header` текущего уровня: снимает дефолтный запрет nginx.
    pub(super) pass_headers: Vec<String>,
    pub(super) pass_headers_local: bool,
    /// `proxy_method` и `proxy_set_body` (значение владеет своим уровнем).
    pub(super) method: Option<crate::proxy::ProxyMethod>,
    pub(super) method_local: bool,
    pub(super) set_body: Option<crate::proxy::ProxyBody>,
    pub(super) set_body_local: bool,
    /// `proxy_pass_request_headers` / `proxy_pass_request_body`.
    pub(super) pass_request_headers: Option<bool>,
    pub(super) pass_request_headers_local: bool,
    pub(super) pass_request_body: Option<bool>,
    pub(super) pass_request_body_local: bool,
    pub(super) pass_trailers: Option<bool>,
    pub(super) pass_trailers_local: bool,
    /// `proxy_ignore_headers`: битовая маска; на уровне накапливается, первый
    /// `proxy_ignore_headers` уровня заменяет унаследованную маску.
    pub(super) ignore_headers: u32,
    pub(super) ignore_headers_local: bool,
    /// `proxy_redirect` текущего уровня. `None` — директива не задана
    /// (наследуется), `Some(vec![])` — явный `off`. Первое правило на уровне
    /// заменяет унаследованный набор целиком, как в nginx.
    pub(super) redirects: Option<Vec<crate::proxy::ProxyRedirect>>,
    pub(super) redirects_local: bool,
    /// `proxy_cookie_domain`: `None` — наследовать, `Some(vec![])` — `off`.
    pub(super) cookie_domains: Option<Vec<crate::proxy::RewriteRule>>,
    pub(super) cookie_domains_local: bool,
    /// `proxy_cookie_path`: `None` — наследовать, `Some(vec![])` — `off`.
    pub(super) cookie_paths: Option<Vec<crate::proxy::RewriteRule>>,
    pub(super) cookie_paths_local: bool,
    /// `proxy_cookie_flags`: `None` — наследовать, `Some(vec![])` — `off`.
    pub(super) cookie_flags: Option<Vec<crate::proxy::CookieFlagsRule>>,
    pub(super) cookie_flags_local: bool,
    pub(super) connect: Option<Duration>,
    pub(super) read: Option<Duration>,
    pub(super) send: Option<Duration>,
    pub(super) http_11: Option<bool>,
    pub(super) next_error: bool,
    pub(super) next_timeout: bool,
    pub(super) next_invalid_header: bool,
    pub(super) next_non_idempotent: bool,
    pub(super) next_status: Vec<u16>,
    /// `proxy_intercept_errors`, `proxy_ignore_client_abort`,
    /// `proxy_force_ranges`: флаги с наследованием и запретом повтора на
    /// одном уровне (nginx `ngx_conf_set_flag_slot`).
    pub(super) intercept_errors: Option<bool>,
    pub(super) intercept_errors_local: bool,
    pub(super) ignore_client_abort: Option<bool>,
    pub(super) ignore_client_abort_local: bool,
    pub(super) force_ranges: Option<bool>,
    pub(super) force_ranges_local: bool,
    /// `proxy_bind`: `None` — директива не задана (наследуется),
    /// `Some(None)` — явный `off` (локальный адрес выбирает ОС),
    /// `Some(Some(bind))` — литерал или шаблон локального адреса для новых
    /// соединений с апстримом.
    pub(super) bind: Option<Option<crate::proxy::ProxyBindSpec>>,
    pub(super) bind_local: bool,
    pub(super) bind_transparent: bool,
    /// `proxy_socket_keepalive` (по умолчанию off).
    pub(super) socket_keepalive: Option<bool>,
    pub(super) socket_keepalive_local: bool,
    /// `proxy_next_upstream_timeout` (0 — без ограничения), `_tries`
    /// (0 — без ограничения), `proxy_limit_rate` (байт/с, 0 — off).
    pub(super) next_upstream_timeout: Option<Duration>,
    pub(super) next_upstream_timeout_local: bool,
    pub(super) next_upstream_tries: Option<u32>,
    pub(super) next_upstream_tries_local: bool,
    pub(super) limit_rate: Option<u64>,
    pub(super) limit_rate_local: bool,
    pub(super) cache_zone: Option<String>,
    pub(super) cache_off: bool,
    pub(super) cache_key: Option<vars::Template>,
    pub(super) cache_valid: Vec<CacheTime>,
    pub(super) cache_valid_set: bool,
    pub(super) valid_here: bool,
    pub(super) cache_methods: Option<Vec<String>>,
    pub(super) methods_here: bool,
    /// `proxy_cache_bypass`: условия отказа от чтения из кэша. `None` в
    /// родителе + пустой Vec у ребёнка означают «наследовать»; `*_here`
    /// отличает отсутствие директив на уровне от явного пустого набора
    /// (пустой набор директивой получить нельзя).
    pub(super) cache_bypass: Vec<vars::Template>,
    pub(super) bypass_here: bool,
    /// `proxy_no_cache`: условия отказа от сохранения ответа в кэш.
    pub(super) cache_no_cache: Vec<vars::Template>,
    pub(super) no_cache_here: bool,
    pub(super) cache_min_uses: Option<u64>,
    pub(super) min_uses_here: bool,
    pub(super) cache_convert_head: Option<bool>,
    pub(super) convert_head_here: bool,
    pub(super) cache_lock: Option<bool>,
    pub(super) lock_here: bool,
    pub(super) cache_lock_timeout: Option<Duration>,
    pub(super) lock_timeout_here: bool,
    pub(super) cache_lock_age: Option<Duration>,
    pub(super) lock_age_here: bool,
    /// `proxy_cache_max_range_offset` (None — не задана, без ограничения).
    pub(super) cache_max_range_offset: Option<u64>,
    pub(super) max_range_offset_here: bool,
    pub(super) stale_error: bool,
    pub(super) stale_timeout: bool,
    pub(super) stale_invalid_header: bool,
    pub(super) stale_updating: bool,
    pub(super) stale_http_500: bool,
    pub(super) stale_http_502: bool,
    pub(super) stale_http_503: bool,
    pub(super) stale_http_504: bool,
    pub(super) stale_http_403: bool,
    pub(super) stale_http_404: bool,
    pub(super) stale_http_429: bool,
    pub(super) stale_here: bool,
    /// `proxy_cache_use_stale off` на текущем уровне: как в nginx, `off`
    /// в списке стирает весь набор на этом уровне и не даёт последующим
    /// директивам того же уровня снова его включить.
    pub(super) stale_off_here: bool,
    pub(super) cache_revalidate: Option<bool>,
    pub(super) revalidate_here: bool,
    pub(super) cache_background_update: Option<bool>,
    pub(super) background_update_here: bool,
    pub(super) mirror: Option<String>,
    pub(super) mirror_body: Option<bool>,
    /// `proxy_buffering` (по умолчанию on) и `proxy_request_buffering` (on).
    pub(super) buffering: Option<bool>,
    pub(super) request_buffering: Option<bool>,
    /// `proxy_buffer_size`, `proxy_buffers number size`,
    /// `proxy_busy_buffers_size`, `proxy_max_temp_file_size`,
    /// `proxy_temp_file_write_size`, `proxy_temp_path`.
    pub(super) buffer_size: Option<usize>,
    pub(super) buffers_count: Option<usize>,
    pub(super) buffers_size: Option<usize>,
    pub(super) busy_buffers_size: Option<usize>,
    pub(super) max_temp_file_size: Option<u64>,
    pub(super) temp_file_write_size: Option<usize>,
    pub(super) temp_path: Option<(PathBuf, Vec<usize>)>,
    /// Директивы буферизации, уже заданные на текущем уровне (duplicate).
    pub(super) buffer_seen: Vec<String>,
    pub(super) ssl_server_name: Option<bool>,
    pub(super) ssl_name: Option<String>,
    pub(super) ssl_verify: Option<bool>,
    pub(super) ssl_trusted_certificate: Option<PathBuf>,
    pub(super) ssl_protocols: Option<(bool, bool)>,
    pub(super) ssl_certificate: Option<PathBuf>,
    pub(super) ssl_certificate_key: Option<PathBuf>,
    pub(super) ssl_session_reuse: Option<bool>,
    /// Директивы proxy_ssl_*, уже заданные на этом уровне (nginx-подобный
    /// duplicate error). Сбрасывается при входе в дочерний контекст.
    pub(super) ssl_seen: Vec<String>,
    /// Effective nginx `resolver` settings (inherited unless overridden at
    /// this level) and the committed async resolver instance. The instance is
    /// rebuilt at the end of a context when `resolver_here` or
    /// `resolver_timeout_here` is set; otherwise the parent's instance is
    /// inherited (and its cache stays shared).
    pub(super) resolver_spec: Option<ResolverSpec>,
    pub(super) resolver_timeout: Duration,
    pub(super) resolver_here: bool,
    pub(super) resolver_timeout_here: bool,
    pub(super) resolver: Option<Arc<crate::dns::Resolver>>,
}

#[derive(Clone)]
pub(super) struct ResolverSpec {
    pub(super) nameservers: Vec<SocketAddr>,
    pub(super) ipv6: bool,
    pub(super) ipv4: bool,
    pub(super) valid: Option<Duration>,
}

pub(super) struct ParsedPass {
    pub(super) target: PassTarget,
    pub(super) uri: Option<String>,
    pub(super) tls: bool,
    /// Аргумент `proxy_pass` как написан (http://host[:port][/uri]) — из него
    /// строится шаблон `proxy_redirect default`, как `plcf->url` в nginx.
    pub(super) raw: String,
    /// Логическое имя цели без порта для TLS-проверки/SNI (хост из
    /// proxy_pass или имя upstream-группы), а не выбранный SocketAddr.
    pub(super) tls_host: String,
    /// Значение `$proxy_host`/Host по умолчанию: логический authority.
    pub(super) host_label: String,
}

pub(super) enum PassTarget {
    Addr(SocketAddr),
    Name(String),
    Host { host: String, port: u16 },
}

pub(super) fn fresh_draft() -> ProxyDraft {
    ProxyDraft {
        headers: Vec::new(),
        headers_local: false,
        hide: Vec::new(),
        hide_local: false,
        pass_headers: Vec::new(),
        pass_headers_local: false,
        method: None,
        method_local: false,
        set_body: None,
        set_body_local: false,
        pass_request_headers: None,
        pass_request_headers_local: false,
        pass_request_body: None,
        pass_request_body_local: false,
        pass_trailers: None,
        pass_trailers_local: false,
        ignore_headers: 0,
        ignore_headers_local: false,
        redirects: None,
        redirects_local: false,
        cookie_domains: None,
        cookie_domains_local: false,
        cookie_paths: None,
        cookie_paths_local: false,
        cookie_flags: None,
        cookie_flags_local: false,
        connect: None,
        read: None,
        send: None,
        http_11: None,
        next_error: true,
        next_timeout: true,
        next_invalid_header: false,
        next_non_idempotent: false,
        next_status: Vec::new(),
        intercept_errors: None,
        intercept_errors_local: false,
        ignore_client_abort: None,
        ignore_client_abort_local: false,
        force_ranges: None,
        force_ranges_local: false,
        bind: None,
        bind_local: false,
        bind_transparent: false,
        socket_keepalive: None,
        socket_keepalive_local: false,
        next_upstream_timeout: None,
        next_upstream_timeout_local: false,
        next_upstream_tries: None,
        next_upstream_tries_local: false,
        limit_rate: None,
        limit_rate_local: false,
        cache_zone: None,
        cache_off: false,
        cache_key: None,
        cache_valid: Vec::new(),
        cache_valid_set: false,
        valid_here: false,
        cache_methods: None,
        methods_here: false,
        cache_bypass: Vec::new(),
        bypass_here: false,
        cache_no_cache: Vec::new(),
        no_cache_here: false,
        cache_min_uses: None,
        min_uses_here: false,
        cache_convert_head: None,
        convert_head_here: false,
        cache_lock: None,
        lock_here: false,
        cache_lock_timeout: None,
        lock_timeout_here: false,
        cache_lock_age: None,
        lock_age_here: false,
        cache_max_range_offset: None,
        max_range_offset_here: false,
        stale_error: false,
        stale_timeout: false,
        stale_invalid_header: false,
        stale_updating: false,
        stale_http_500: false,
        stale_http_502: false,
        stale_http_503: false,
        stale_http_504: false,
        stale_http_403: false,
        stale_http_404: false,
        stale_http_429: false,
        stale_here: false,
        stale_off_here: false,
        cache_revalidate: None,
        revalidate_here: false,
        cache_background_update: None,
        background_update_here: false,
        mirror: None,
        mirror_body: None,
        buffering: None,
        request_buffering: None,
        buffer_size: None,
        buffers_count: None,
        buffers_size: None,
        busy_buffers_size: None,
        max_temp_file_size: None,
        temp_file_write_size: None,
        temp_path: None,
        buffer_seen: Vec::new(),
        ssl_server_name: None,
        ssl_name: None,
        ssl_verify: None,
        ssl_trusted_certificate: None,
        ssl_protocols: None,
        ssl_certificate: None,
        ssl_certificate_key: None,
        ssl_session_reuse: None,
        ssl_seen: Vec::new(),
        resolver_spec: None,
        resolver_timeout: Duration::from_secs(30),
        resolver_here: false,
        resolver_timeout_here: false,
        resolver: None,
    }
}

pub(super) fn child_draft(parent: &ProxyDraft) -> ProxyDraft {
    let mut draft = parent.clone();
    draft.headers_local = false;
    draft.hide_local = false;
    draft.pass_headers_local = false;
    draft.method_local = false;
    draft.set_body_local = false;
    draft.pass_request_headers_local = false;
    draft.pass_request_body_local = false;
    draft.pass_trailers_local = false;
    draft.ignore_headers_local = false;
    draft.intercept_errors_local = false;
    draft.ignore_client_abort_local = false;
    draft.force_ranges_local = false;
    draft.bind_local = false;
    draft.socket_keepalive_local = false;
    draft.next_upstream_timeout_local = false;
    draft.next_upstream_tries_local = false;
    draft.limit_rate_local = false;
    draft.valid_here = false;
    draft.methods_here = false;
    draft.bypass_here = false;
    draft.no_cache_here = false;
    draft.min_uses_here = false;
    draft.convert_head_here = false;
    draft.lock_here = false;
    draft.lock_timeout_here = false;
    draft.lock_age_here = false;
    draft.max_range_offset_here = false;
    draft.stale_here = false;
    draft.stale_off_here = false;
    draft.revalidate_here = false;
    draft.background_update_here = false;
    draft.redirects_local = false;
    draft.cookie_domains_local = false;
    draft.cookie_paths_local = false;
    draft.cookie_flags_local = false;
    draft.buffer_seen.clear();
    draft.ssl_seen.clear();
    draft.resolver_here = false;
    draft.resolver_timeout_here = false;
    draft
}

impl ProxyDraft {
    /// Build the async resolver for this context when `resolver` or
    /// `resolver_timeout` was set here. Without a local override the inherited
    /// instance (shared cache) is kept.
    pub(super) fn commit_resolver(&mut self) {
        if !(self.resolver_here || self.resolver_timeout_here) {
            return;
        }
        self.resolver = self.resolver_spec.as_ref().map(|spec| {
            Arc::new(crate::dns::Resolver::new(crate::dns::ResolverConfig {
                nameservers: spec.nameservers.clone(),
                timeout: self.resolver_timeout,
                ipv6: spec.ipv6,
                ipv4: spec.ipv4,
                valid: spec.valid,
                cache_capacity: crate::dns::ResolverConfig::DEFAULT_CACHE_CAPACITY,
            }))
        });
    }
}

pub(super) fn is_proxy_directive(name: &str) -> bool {
    matches!(
        name,
        "proxy_set_header"
            | "proxy_hide_header"
            | "proxy_pass_header"
            | "proxy_ignore_headers"
            | "proxy_method"
            | "proxy_set_body"
            | "proxy_pass_request_headers"
            | "proxy_pass_request_body"
            | "proxy_pass_trailers"
            | "proxy_redirect"
            | "proxy_cookie_domain"
            | "proxy_cookie_path"
            | "proxy_cookie_flags"
            | "proxy_connect_timeout"
            | "proxy_read_timeout"
            | "proxy_send_timeout"
            | "proxy_http_version"
            | "proxy_next_upstream"
            | "proxy_next_upstream_timeout"
            | "proxy_next_upstream_tries"
            | "proxy_intercept_errors"
            | "proxy_ignore_client_abort"
            | "proxy_limit_rate"
            | "proxy_force_ranges"
            | "proxy_bind"
            | "proxy_socket_keepalive"
            | "proxy_cache"
            | "proxy_cache_valid"
            | "proxy_cache_key"
            | "proxy_cache_methods"
            | "proxy_cache_use_stale"
            | "proxy_cache_lock"
            | "proxy_cache_lock_timeout"
            | "proxy_cache_lock_age"
            | "proxy_cache_background_update"
            | "proxy_cache_revalidate"
            | "proxy_cache_bypass"
            | "proxy_no_cache"
            | "proxy_cache_min_uses"
            | "proxy_cache_purge"
            | "proxy_cache_convert_head"
            | "proxy_cache_max_range_offset"
            | "proxy_store"
            | "proxy_store_access"
            | "mirror"
            | "mirror_request_body"
            | "proxy_ssl_server_name"
            | "proxy_ssl_name"
            | "proxy_ssl_verify"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify_depth"
            | "proxy_ssl_protocols"
            | "proxy_ssl_certificate"
            | "proxy_ssl_certificate_key"
            | "proxy_ssl_session_reuse"
            | "proxy_ssl_ciphers"
            | "proxy_ssl_crl"
            | "proxy_ssl_password_file"
            | "proxy_ssl_conf_command"
            | "proxy_ssl_certificate_cache"
            | "proxy_ssl_key_log"
            | "proxy_buffering"
            | "proxy_request_buffering"
            | "proxy_buffer_size"
            | "proxy_buffers"
            | "proxy_busy_buffers_size"
            | "proxy_max_temp_file_size"
            | "proxy_temp_file_write_size"
            | "proxy_temp_path"
            | "resolver"
            | "resolver_timeout"
    )
}

pub(super) fn apply_proxy(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
    known: &HashSet<String>,
    base: &Path,
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    match name {
        "proxy_set_header" => {
            if args.len() != 2 {
                return Err(placed.invalid("proxy_set_header: имя и значение"));
            }
            if !header_token(&args[0]) {
                return Err(placed.invalid("proxy_set_header: имя"));
            }
            let text = &args[1];
            if text
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(placed.invalid("proxy_set_header: перевод строки в значении"));
            }
            let (value, template) = match header_val(name, text, placed) {
                Ok(value) => (value, None),
                Err(legacy) => {
                    // Переменные сверх legacy-набора (`$host`, `$remote_addr`,
                    // `$http_*`, `$proxy_add_x_forwarded_for`) — полноценный
                    // шаблон, в том числе с `auth_request_set`-переменными.
                    if !text.contains('$') {
                        return Err(legacy);
                    }
                    let template = vars::parse_template(text, false, known).map_err(|message| {
                        placed.invalid(format!("proxy_set_header: {message}"))
                    })?;
                    (HeaderVal::Literal(String::new()), Some(template))
                }
            };
            if !draft.headers_local {
                draft.headers.clear();
                draft.headers_local = true;
            }
            draft.headers.push(SetHeader {
                name: args[0].clone(),
                value,
                template,
            });
        }
        "proxy_hide_header" => {
            let name = one_string(args, placed)?;
            if !header_token(&name) {
                return Err(placed.invalid("proxy_hide_header: имя"));
            }
            if !draft.hide_local {
                draft.hide.clear();
                draft.hide_local = true;
            }
            draft.hide.push(name.to_ascii_lowercase());
        }
        "proxy_pass_header" => {
            let name = one_string(args, placed)?;
            if !header_token(&name) {
                return Err(placed.invalid("proxy_pass_header: имя"));
            }
            if !draft.pass_headers_local {
                draft.pass_headers.clear();
                draft.pass_headers_local = true;
            }
            draft.pass_headers.push(name.to_ascii_lowercase());
        }
        "proxy_ignore_headers" => {
            if args.is_empty() {
                return Err(placed.invalid("proxy_ignore_headers: field ..."));
            }
            let mut mask = 0u32;
            for arg in args {
                let Some(bit) = crate::proxy::ignore_header_bit(arg) else {
                    return Err(placed.invalid(format!("proxy_ignore_headers: {arg}")));
                };
                mask |= bit;
            }
            if !draft.ignore_headers_local {
                draft.ignore_headers = 0;
                draft.ignore_headers_local = true;
            }
            draft.ignore_headers |= mask;
        }
        "proxy_method" => {
            if args.len() != 1 {
                return Err(placed.invalid("proxy_method: method"));
            }
            if draft.method_local {
                return Err(placed.invalid("proxy_method: директива уже задана"));
            }
            draft.method = Some(parse_proxy_method(&args[0], placed, known)?);
            draft.method_local = true;
        }
        "proxy_set_body" => {
            if args.len() != 1 {
                return Err(placed.invalid("proxy_set_body: value"));
            }
            if draft.set_body_local {
                return Err(placed.invalid("proxy_set_body: директива уже задана"));
            }
            let template = vars::parse_template(&args[0], false, known)
                .map_err(|message| placed.invalid(format!("proxy_set_body: {message}")))?;
            draft.set_body = Some(match template.as_static() {
                Some(text) => {
                    crate::proxy::ProxyBody::Literal(bytes::Bytes::copy_from_slice(text.as_bytes()))
                }
                None => crate::proxy::ProxyBody::Template(template),
            });
            draft.set_body_local = true;
        }
        "proxy_pass_request_headers" => {
            if draft.pass_request_headers_local {
                return Err(placed.invalid("proxy_pass_request_headers: директива уже задана"));
            }
            draft.pass_request_headers = Some(on_off(args, placed, name)?);
            draft.pass_request_headers_local = true;
        }
        "proxy_pass_request_body" => {
            if draft.pass_request_body_local {
                return Err(placed.invalid("proxy_pass_request_body: директива уже задана"));
            }
            draft.pass_request_body = Some(on_off(args, placed, name)?);
            draft.pass_request_body_local = true;
        }
        "proxy_redirect" => {
            if args.is_empty() || args.len() > 2 {
                return Err(placed.invalid("proxy_redirect: off | default | redirect replacement"));
            }
            if args.len() == 1 {
                if args[0] == "off" {
                    if draft.redirects_local {
                        return Err(placed
                            .invalid("proxy_redirect: off нельзя сочетать с другими правилами"));
                    }
                    draft.redirects = Some(Vec::new());
                    draft.redirects_local = true;
                    return Ok(());
                }
                if args[0] != "default" {
                    return Err(placed.invalid(format!(
                        "proxy_redirect: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.redirects_local && draft.redirects.as_ref().is_some_and(Vec::is_empty) {
                    return Err(
                        placed.invalid("proxy_redirect: off нельзя сочетать с другими правилами")
                    );
                }
                if !draft.redirects_local {
                    draft.redirects = Some(Vec::new());
                    draft.redirects_local = true;
                }
                draft
                    .redirects
                    .get_or_insert_with(Vec::new)
                    .push(crate::proxy::ProxyRedirect::Default);
                return Ok(());
            }
            let rule = parse_redirect_rule(&args[0], &args[1], placed, known)?;
            if draft.redirects_local && draft.redirects.as_ref().is_some_and(Vec::is_empty) {
                return Err(
                    placed.invalid("proxy_redirect: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.redirects_local {
                draft.redirects = Some(Vec::new());
                draft.redirects_local = true;
            }
            draft
                .redirects
                .get_or_insert_with(Vec::new)
                .push(crate::proxy::ProxyRedirect::Rule(rule));
        }
        "proxy_cookie_domain" => {
            if args.is_empty() || args.len() > 2 {
                return Err(placed.invalid("proxy_cookie_domain: off | domain replacement"));
            }
            if args.len() == 1 {
                if args[0] != "off" {
                    return Err(placed.invalid(format!(
                        "proxy_cookie_domain: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.cookie_domains_local {
                    return Err(placed
                        .invalid("proxy_cookie_domain: off нельзя сочетать с другими правилами"));
                }
                draft.cookie_domains = Some(Vec::new());
                draft.cookie_domains_local = true;
                return Ok(());
            }
            let rule = parse_cookie_domain_rule(&args[0], &args[1], placed, known)?;
            if draft.cookie_domains_local
                && draft.cookie_domains.as_ref().is_some_and(Vec::is_empty)
            {
                return Err(
                    placed.invalid("proxy_cookie_domain: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.cookie_domains_local {
                draft.cookie_domains = Some(Vec::new());
                draft.cookie_domains_local = true;
            }
            draft.cookie_domains.get_or_insert_with(Vec::new).push(rule);
        }
        "proxy_cookie_path" => {
            if args.is_empty() || args.len() > 2 {
                return Err(placed.invalid("proxy_cookie_path: off | path replacement"));
            }
            if args.len() == 1 {
                if args[0] != "off" {
                    return Err(placed.invalid(format!(
                        "proxy_cookie_path: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.cookie_paths_local {
                    return Err(placed
                        .invalid("proxy_cookie_path: off нельзя сочетать с другими правилами"));
                }
                draft.cookie_paths = Some(Vec::new());
                draft.cookie_paths_local = true;
                return Ok(());
            }
            let rule = parse_cookie_path_rule(&args[0], &args[1], placed, known)?;
            if draft.cookie_paths_local && draft.cookie_paths.as_ref().is_some_and(Vec::is_empty) {
                return Err(
                    placed.invalid("proxy_cookie_path: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.cookie_paths_local {
                draft.cookie_paths = Some(Vec::new());
                draft.cookie_paths_local = true;
            }
            draft.cookie_paths.get_or_insert_with(Vec::new).push(rule);
        }
        "proxy_cookie_flags" => {
            if args.is_empty() {
                return Err(placed.invalid("proxy_cookie_flags: cookie и флаги"));
            }
            if args.len() == 1 {
                if args[0] != "off" {
                    return Err(placed.invalid(format!(
                        "proxy_cookie_flags: неизвестный параметр ({})",
                        args[0]
                    )));
                }
                if draft.cookie_flags_local {
                    return Err(placed
                        .invalid("proxy_cookie_flags: off нельзя сочетать с другими правилами"));
                }
                draft.cookie_flags = Some(Vec::new());
                draft.cookie_flags_local = true;
                return Ok(());
            }
            let rule = parse_cookie_flags_rule(&args[0], &args[1..], placed, known)?;
            if draft.cookie_flags_local && draft.cookie_flags.as_ref().is_some_and(Vec::is_empty) {
                return Err(
                    placed.invalid("proxy_cookie_flags: off нельзя сочетать с другими правилами")
                );
            }
            if !draft.cookie_flags_local {
                draft.cookie_flags = Some(Vec::new());
                draft.cookie_flags_local = true;
            }
            draft.cookie_flags.get_or_insert_with(Vec::new).push(rule);
        }
        "proxy_connect_timeout" => {
            draft.connect = Some(proxy_time("proxy_connect_timeout", args, placed)?);
        }
        "proxy_read_timeout" => {
            draft.read = Some(proxy_time("proxy_read_timeout", args, placed)?);
        }
        "proxy_send_timeout" => {
            draft.send = Some(proxy_time("proxy_send_timeout", args, placed)?);
        }
        "proxy_pass_trailers" => {
            if draft.pass_trailers_local {
                return Err(placed.invalid("proxy_pass_trailers: директива уже задана"));
            }
            draft.pass_trailers = Some(on_off(args, placed, name)?);
            draft.pass_trailers_local = true;
        }
        "proxy_http_version" => {
            let value = one_string(args, placed)?;
            draft.http_11 = Some(match value.as_str() {
                "1.1" => true,
                "1.0" => false,
                _ => return Err(placed.invalid("proxy_http_version: 1.0 или 1.1")),
            });
        }
        "proxy_buffering" => {
            buffer_once(draft, name, placed)?;
            draft.buffering = Some(on_off(args, placed, name)?);
        }
        "proxy_request_buffering" => {
            buffer_once(draft, name, placed)?;
            draft.request_buffering = Some(on_off(args, placed, name)?);
        }
        "proxy_buffer_size" => {
            buffer_once(draft, name, placed)?;
            let size = proxy_buffer_size(name, args, placed)?;
            draft.buffer_size = Some(size);
        }
        "proxy_buffers" => {
            buffer_once(draft, name, placed)?;
            let [number, size] = args else {
                return Err(placed.invalid("proxy_buffers: число и размер"));
            };
            let number = parse_u32(number).map_err(|_| {
                placed.invalid(format!("proxy_buffers: неверное число буферов ({number})"))
            })?;
            if number == 0 {
                return Err(placed.invalid("proxy_buffers: число буферов 0"));
            }
            let size = parse_size(size)
                .map_err(|_| placed.invalid(format!("proxy_buffers: не размер буфера ({size})")))?;
            if size == 0 {
                return Err(placed.invalid("proxy_buffers: размер буфера 0"));
            }
            let count = usize::try_from(number)
                .map_err(|_| placed.invalid("proxy_buffers: слишком много буферов"))?;
            let size = usize::try_from(size)
                .map_err(|_| placed.invalid("proxy_buffers: слишком большой буфер"))?;
            draft.buffers_count = Some(count);
            draft.buffers_size = Some(size);
        }
        "proxy_busy_buffers_size" => {
            buffer_once(draft, name, placed)?;
            let size = proxy_buffer_size(name, args, placed)?;
            draft.busy_buffers_size = Some(size);
        }
        "proxy_max_temp_file_size" => {
            buffer_once(draft, name, placed)?;
            let [value] = args else {
                return Err(placed.invalid("proxy_max_temp_file_size: один размер"));
            };
            if value == "off" {
                return Err(placed.invalid("proxy_max_temp_file_size: не размер (off)"));
            }
            let size = parse_size(value).map_err(|_| {
                placed.invalid(format!("proxy_max_temp_file_size: не размер ({value})"))
            })?;
            draft.max_temp_file_size = Some(size);
        }
        "proxy_temp_file_write_size" => {
            buffer_once(draft, name, placed)?;
            let size = proxy_buffer_size(name, args, placed)?;
            draft.temp_file_write_size = Some(size);
        }
        "proxy_temp_path" => {
            buffer_once(draft, name, placed)?;
            if args.is_empty() || args.len() > 4 {
                return Err(
                    placed.invalid("proxy_temp_path: путь и до трёх уровней каталогов (1..3)")
                );
            }
            reject_var_path(&args[0], placed, name)?;
            let path = config_file(base, &args[0], placed, name)?;
            let mut levels = Vec::new();
            for level in &args[1..] {
                let value = parse_u32(level).map_err(|_| {
                    placed.invalid(format!("proxy_temp_path: неверный уровень ({level})"))
                })?;
                if !(1..=3).contains(&value) {
                    return Err(
                        placed.invalid(format!("proxy_temp_path: уровень вне 1..3 ({level})"))
                    );
                }
                levels.push(value as usize);
            }
            draft.temp_path = Some((path, levels));
        }
        "proxy_next_upstream_timeout" => {
            if draft.next_upstream_timeout_local {
                return Err(placed.invalid("proxy_next_upstream_timeout: директива уже задана"));
            }
            draft.next_upstream_timeout = Some(one_time(args, placed)?);
            draft.next_upstream_timeout_local = true;
        }
        "proxy_next_upstream_tries" => {
            if draft.next_upstream_tries_local {
                return Err(placed.invalid("proxy_next_upstream_tries: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("proxy_next_upstream_tries: не число ({text})")));
            }
            let value: u32 = text.parse().map_err(|_| {
                placed.invalid(format!("proxy_next_upstream_tries: не число ({text})"))
            })?;
            draft.next_upstream_tries = Some(value);
            draft.next_upstream_tries_local = true;
        }
        "proxy_intercept_errors" => {
            if draft.intercept_errors_local {
                return Err(placed.invalid("proxy_intercept_errors: директива уже задана"));
            }
            draft.intercept_errors = Some(on_off(args, placed, name)?);
            draft.intercept_errors_local = true;
        }
        "proxy_ignore_client_abort" => {
            if draft.ignore_client_abort_local {
                return Err(placed.invalid("proxy_ignore_client_abort: директива уже задана"));
            }
            draft.ignore_client_abort = Some(on_off(args, placed, name)?);
            draft.ignore_client_abort_local = true;
        }
        "proxy_force_ranges" => {
            if draft.force_ranges_local {
                return Err(placed.invalid("proxy_force_ranges: директива уже задана"));
            }
            draft.force_ranges = Some(on_off(args, placed, name)?);
            draft.force_ranges_local = true;
        }
        "proxy_bind" => {
            if draft.bind_local {
                return Err(placed.invalid("proxy_bind: директива уже задана"));
            }
            if args.is_empty() {
                return Err(placed.invalid("proxy_bind: адрес или off"));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid("proxy_bind: off без параметров"));
                }
                draft.bind = Some(None);
                draft.bind_transparent = false;
            } else {
                let transparent = bind_transparent_flag("proxy_bind", args, placed)?;
                draft.bind = Some(Some(parse_proxy_bind(&args[0], placed, known, false)?));
                draft.bind_transparent = transparent;
            }
            draft.bind_local = true;
        }
        "proxy_socket_keepalive" => {
            if draft.socket_keepalive_local {
                return Err(placed.invalid("proxy_socket_keepalive: директива уже задана"));
            }
            draft.socket_keepalive = Some(on_off(args, placed, name)?);
            draft.socket_keepalive_local = true;
        }
        "proxy_limit_rate" => {
            if draft.limit_rate_local {
                return Err(placed.invalid("proxy_limit_rate: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.contains('$') {
                return Err(placed
                    .invalid("proxy_limit_rate: переменные в rate есть в nginx, у нас пока нет"));
            }
            let rate = parse_size(&text)
                .map_err(|_| placed.invalid(format!("proxy_limit_rate: не размер ({text})")))?;
            draft.limit_rate = Some(rate);
            draft.limit_rate_local = true;
        }
        "proxy_next_upstream" => {
            if args.is_empty() {
                return Err(placed.invalid("proxy_next_upstream без аргументов"));
            }
            if args.iter().any(|arg| arg == "off") {
                if args.len() != 1 {
                    return Err(placed.invalid("proxy_next_upstream: off отдельно"));
                }
                draft.next_error = false;
                draft.next_timeout = false;
                draft.next_invalid_header = false;
                draft.next_non_idempotent = false;
                draft.next_status.clear();
                return Ok(());
            }
            draft.next_error = false;
            draft.next_timeout = false;
            draft.next_invalid_header = false;
            draft.next_non_idempotent = false;
            draft.next_status.clear();
            for arg in args {
                match arg.as_str() {
                    "error" => draft.next_error = true,
                    "invalid_header" => draft.next_invalid_header = true,
                    "timeout" => draft.next_timeout = true,
                    "non_idempotent" => draft.next_non_idempotent = true,
                    other if other.starts_with("http_") => {
                        let code: u16 = other[5..]
                            .parse()
                            .map_err(|_| placed.invalid(format!("proxy_next_upstream: {other}")))?;
                        if !(300..=599).contains(&code) {
                            return Err(placed.invalid(format!("proxy_next_upstream: {other}")));
                        }
                        draft.next_status.push(code);
                    }
                    _ => return Err(placed.invalid(format!("proxy_next_upstream: {arg}"))),
                }
            }
        }
        "proxy_cache" => {
            let value = one_string(args, placed)?;
            if value == "off" {
                draft.cache_off = true;
                draft.cache_zone = None;
            } else if zone_name(&value) {
                draft.cache_off = false;
                draft.cache_zone = Some(value);
            } else {
                return Err(placed.invalid("proxy_cache: зона или off"));
            }
        }
        "proxy_cache_valid" => parse_cache_valid(args, placed, draft)?,
        "proxy_cache_key" => {
            let text = one_string(args, placed)?;
            draft.cache_key = Some(parse_cache_key(&text, known, placed)?);
        }
        "proxy_cache_methods" => parse_cache_methods(args, placed, draft)?,
        "proxy_cache_bypass" => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_bypass,
            &mut draft.bypass_here,
        )?,
        "proxy_no_cache" => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_no_cache,
            &mut draft.no_cache_here,
        )?,
        "proxy_cache_min_uses" => {
            if draft.min_uses_here {
                return Err(placed.invalid("proxy_cache_min_uses: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid("proxy_cache_min_uses: целое число"));
            }
            let value: u64 = text
                .parse()
                .map_err(|_| placed.invalid("proxy_cache_min_uses: целое число"))?;
            draft.cache_min_uses = Some(value);
            draft.min_uses_here = true;
        }
        "proxy_cache_convert_head" => {
            if draft.convert_head_here {
                return Err(placed.invalid("proxy_cache_convert_head: директива уже задана"));
            }
            draft.cache_convert_head = Some(on_off(args, placed, name)?);
            draft.convert_head_here = true;
        }
        "proxy_cache_use_stale" => parse_cache_stale(args, placed, draft)?,
        "proxy_cache_lock" => {
            if draft.lock_here {
                return Err(placed.invalid("proxy_cache_lock: директива уже задана"));
            }
            draft.cache_lock = Some(on_off(args, placed, name)?);
            draft.lock_here = true;
        }
        "proxy_cache_lock_timeout" => {
            if draft.lock_timeout_here {
                return Err(placed.invalid("proxy_cache_lock_timeout: директива уже задана"));
            }
            draft.cache_lock_timeout = Some(cache_lock_time(name, args, placed)?);
            draft.lock_timeout_here = true;
        }
        "proxy_cache_lock_age" => {
            if draft.lock_age_here {
                return Err(placed.invalid("proxy_cache_lock_age: директива уже задана"));
            }
            draft.cache_lock_age = Some(cache_lock_time(name, args, placed)?);
            draft.lock_age_here = true;
        }
        "proxy_cache_max_range_offset" => {
            if draft.max_range_offset_here {
                return Err(placed.invalid("proxy_cache_max_range_offset: директива уже задана"));
            }
            let text = one_string(args, placed)?;
            if text.contains('$') {
                return Err(placed.invalid(
                    "proxy_cache_max_range_offset: переменные есть в nginx, у нас пока нет",
                ));
            }
            let offset = parse_size(&text).map_err(|_| {
                placed.invalid(format!("proxy_cache_max_range_offset: не размер ({text})"))
            })?;
            // nginx хранит значение в off_t: больше NGX_MAX_OFF_T_VALUE не принимает.
            if offset > i64::MAX as u64 {
                return Err(placed.invalid(format!(
                    "proxy_cache_max_range_offset: слишком большое значение ({text})"
                )));
            }
            draft.cache_max_range_offset = Some(offset);
            draft.max_range_offset_here = true;
        }
        "proxy_cache_revalidate" => {
            if draft.revalidate_here {
                return Err(placed.invalid("proxy_cache_revalidate: директива уже задана"));
            }
            draft.cache_revalidate = Some(on_off(args, placed, name)?);
            draft.revalidate_here = true;
        }
        "proxy_cache_background_update" => {
            if draft.background_update_here {
                return Err(placed.invalid("proxy_cache_background_update: директива уже задана"));
            }
            draft.cache_background_update = Some(on_off(args, placed, name)?);
            draft.background_update_here = true;
        }
        "mirror" => parse_mirror(args, placed, draft)?,
        "mirror_request_body" => {
            draft.mirror_body = Some(on_off(args, placed, name)?);
        }
        "resolver" => {
            if draft.resolver_here {
                return Err(placed.invalid("resolver: директива уже задана на этом уровне"));
            }
            draft.resolver_spec = if resolver_is_off(args) {
                None
            } else {
                Some(parse_resolver(args, placed)?)
            };
            draft.resolver_here = true;
        }
        "resolver_timeout" => {
            if draft.resolver_timeout_here {
                return Err(placed.invalid("resolver_timeout: директива уже задана на этом уровне"));
            }
            draft.resolver_timeout = parse_resolver_timeout(args, placed)?;
            draft.resolver_timeout_here = true;
        }
        "proxy_cache_purge" | "proxy_store" | "proxy_store_access" => {
            return Err(placed.invalid(format!("{name} есть в nginx, у нас пока нет")));
        }
        "proxy_ssl_server_name" => {
            ssl_once(draft, name, placed)?;
            draft.ssl_server_name = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_name" => {
            ssl_once(draft, name, placed)?;
            let value = one_string(args, placed)?;
            if !crate::tls::valid_client_name(&value) {
                return Err(placed.invalid(
                    "proxy_ssl_name: только литеральное DNS-имя или IP без порта, схемы, пути и $",
                ));
            }
            draft.ssl_name = Some(value);
        }
        "proxy_ssl_verify" => {
            ssl_once(draft, name, placed)?;
            let value = on_off(args, placed, name)?;
            draft.ssl_verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "proxy_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "proxy_ssl_trusted_certificate" => {
            ssl_once(draft, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.ssl_trusted_certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_protocols" => {
            ssl_once(draft, name, placed)?;
            draft.ssl_protocols = Some(parse_proxy_protocols(args, placed)?);
        }
        "proxy_ssl_certificate" => {
            ssl_once(draft, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.ssl_certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_certificate_key" => {
            ssl_once(draft, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.ssl_certificate_key = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_session_reuse" => {
            ssl_once(draft, name, placed)?;
            draft.ssl_session_reuse = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_verify_depth"
        | "proxy_ssl_ciphers"
        | "proxy_ssl_crl"
        | "proxy_ssl_password_file"
        | "proxy_ssl_conf_command"
        | "proxy_ssl_certificate_cache"
        | "proxy_ssl_key_log" => {
            return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

/// Шаблон значения директив переписывания заголовков: переменные проверяются
/// по известным именам, захваты регулярных выражений (`$1`..`$9`) не
/// поддерживаются и отвергаются как неизвестная переменная.
pub(super) fn rewrite_template(
    directive: &str,
    raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<vars::Template, ConfigError> {
    if raw
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid(format!("{directive}: перевод строки в значении")));
    }
    vars::parse_template(raw, false, known)
        .map_err(|err| placed.invalid(format!("{directive}: {err}")))
}

pub(super) fn rewrite_regex(
    directive: &str,
    pattern: &str,
    ignore_case: bool,
    placed: &Placed,
) -> Result<regex::Regex, ConfigError> {
    compile_regex(pattern, ignore_case).map_err(|err| match err {
        ConfigError::Invalid(message) => placed.invalid(format!("{directive}: {message}")),
        other => other,
    })
}

pub(super) fn parse_redirect_rule(
    pattern_raw: &str,
    replacement_raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::RewriteRule, ConfigError> {
    if pattern_raw.is_empty() {
        return Err(placed.invalid("proxy_redirect: пустой шаблон"));
    }
    let replacement = rewrite_template("proxy_redirect", replacement_raw, placed, known)?;
    if let Some(rest) = pattern_raw.strip_prefix('~') {
        let (ignore_case, body) = match rest.strip_prefix('*') {
            Some(body) => (true, body),
            None => (false, rest),
        };
        let pattern = rewrite_regex("proxy_redirect", body, ignore_case, placed)?;
        Ok(crate::proxy::RewriteRule::Regex {
            pattern,
            replacement,
        })
    } else {
        let pattern = rewrite_template("proxy_redirect", pattern_raw, placed, known)?;
        Ok(crate::proxy::RewriteRule::Text {
            pattern,
            replacement,
        })
    }
}

pub(super) fn bad_cookie_value_char(byte: u8) -> bool {
    byte < 0x20 || byte == 0x7f || byte == b';'
}

pub(super) fn parse_cookie_domain_rule(
    from_raw: &str,
    to_raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::RewriteRule, ConfigError> {
    if let Some(body) = from_raw.strip_prefix('~') {
        // nginx всегда компилирует regex для Domain без учёта регистра.
        let pattern = rewrite_regex("proxy_cookie_domain", body, true, placed)?;
        let replacement = rewrite_template("proxy_cookie_domain", to_raw, placed, known)?;
        return Ok(crate::proxy::RewriteRule::Regex {
            pattern,
            replacement,
        });
    }
    // Ведущая точка в обеих частях литеральной формы отбрасывается; точка
    // исходного значения при этом сохраняется (ngx_http_proxy_rewrite_domain_handler).
    let from = from_raw.strip_prefix('.').unwrap_or(from_raw);
    let to = to_raw.strip_prefix('.').unwrap_or(to_raw);
    if from.is_empty() {
        return Err(placed.invalid("proxy_cookie_domain: пустой домен"));
    }
    for (what, value) in [("from", from), ("to", to)] {
        if value.bytes().any(|byte| {
            bad_cookie_value_char(byte)
                || byte.is_ascii_whitespace()
                || byte == b'/'
                || byte == b'='
        }) {
            return Err(
                placed.invalid(format!("proxy_cookie_domain: недопустимый символ в {what}"))
            );
        }
    }
    let pattern = rewrite_template("proxy_cookie_domain", from, placed, known)?;
    let replacement = rewrite_template("proxy_cookie_domain", to, placed, known)?;
    Ok(crate::proxy::RewriteRule::Text {
        pattern,
        replacement,
    })
}

pub(super) fn parse_cookie_path_rule(
    from_raw: &str,
    to_raw: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::RewriteRule, ConfigError> {
    if let Some(rest) = from_raw.strip_prefix('~') {
        let (ignore_case, body) = match rest.strip_prefix('*') {
            Some(body) => (true, body),
            None => (false, rest),
        };
        let pattern = rewrite_regex("proxy_cookie_path", body, ignore_case, placed)?;
        let replacement = rewrite_template("proxy_cookie_path", to_raw, placed, known)?;
        return Ok(crate::proxy::RewriteRule::Regex {
            pattern,
            replacement,
        });
    }
    if from_raw.is_empty() {
        return Err(placed.invalid("proxy_cookie_path: пустой путь"));
    }
    for (what, value) in [("from", from_raw), ("to", to_raw)] {
        if value.bytes().any(bad_cookie_value_char) {
            return Err(placed.invalid(format!("proxy_cookie_path: недопустимый символ в {what}")));
        }
    }
    let pattern = rewrite_template("proxy_cookie_path", from_raw, placed, known)?;
    let replacement = rewrite_template("proxy_cookie_path", to_raw, placed, known)?;
    Ok(crate::proxy::RewriteRule::Text {
        pattern,
        replacement,
    })
}

pub(super) fn parse_cookie_flags_rule(
    cookie_raw: &str,
    flags_raw: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::CookieFlagsRule, ConfigError> {
    use crate::proxy::{
        CookieFlagsRule, CookieName, COOKIE_HTTPONLY_OFF, COOKIE_HTTPONLY_ON, COOKIE_SAMESITE_LAX,
        COOKIE_SAMESITE_NONE, COOKIE_SAMESITE_OFF, COOKIE_SAMESITE_STRICT, COOKIE_SECURE_OFF,
        COOKIE_SECURE_ON,
    };
    let cookie = if let Some(body) = cookie_raw.strip_prefix('~') {
        // nginx компилирует regex имени cookie без учёта регистра.
        CookieName::Regex(rewrite_regex("proxy_cookie_flags", body, true, placed)?)
    } else {
        if cookie_raw.is_empty() {
            return Err(placed.invalid("proxy_cookie_flags: пустое имя cookie"));
        }
        CookieName::Name(rewrite_template(
            "proxy_cookie_flags",
            cookie_raw,
            placed,
            known,
        )?)
    };
    let mut flags = 0u32;
    for raw in flags_raw {
        let lower = raw.to_ascii_lowercase();
        let bit = match lower.as_str() {
            "secure" => COOKIE_SECURE_ON,
            "nosecure" => COOKIE_SECURE_OFF,
            "httponly" => COOKIE_HTTPONLY_ON,
            "nohttponly" => COOKIE_HTTPONLY_OFF,
            "samesite=strict" => COOKIE_SAMESITE_STRICT,
            "samesite=lax" => COOKIE_SAMESITE_LAX,
            "samesite=none" => COOKIE_SAMESITE_NONE,
            "nosamesite" => COOKIE_SAMESITE_OFF,
            _ => {
                return Err(placed.invalid(format!("proxy_cookie_flags: неизвестный флаг ({raw})")))
            }
        };
        flags |= bit;
    }
    if flags == 0 {
        return Err(placed.invalid("proxy_cookie_flags: нет флагов"));
    }
    Ok(CookieFlagsRule { cookie, flags })
}

pub(super) fn ssl_once(
    draft: &mut ProxyDraft,
    name: &str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    seen_once(&mut draft.ssl_seen, name, placed)
}

pub(super) fn seen_once(
    seen: &mut Vec<String>,
    name: &str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if seen.iter().any(|item| item == name) {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    seen.push(name.to_string());
    Ok(())
}

/// Like nginx slot setters: запись одной директивы буферизации на уровне
/// контекста не допускается (на дочернем уровне — унаследованное значение
/// свободно перекрывается).
pub(super) fn buffer_once(
    draft: &mut ProxyDraft,
    name: &str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if draft.buffer_seen.iter().any(|item| item == name) {
        return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
    }
    draft.buffer_seen.push(name.to_string());
    Ok(())
}

/// Один положительный размер для директив буферизации.
pub(super) fn proxy_buffer_size(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<usize, ConfigError> {
    let [value] = args else {
        return Err(placed.invalid(format!("{name}: один размер")));
    };
    if value == "off" {
        return Err(placed.invalid(format!("{name}: не размер (off)")));
    }
    let size =
        parse_size(value).map_err(|_| placed.invalid(format!("{name}: не размер ({value})")))?;
    if size == 0 {
        return Err(placed.invalid(format!("{name}: размер должен быть больше 0")));
    }
    usize::try_from(size).map_err(|_| placed.invalid(format!("{name}: слишком большой размер")))
}

pub(super) fn parse_proxy_protocols(
    args: &[String],
    placed: &Placed,
) -> Result<(bool, bool), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("proxy_ssl_protocols пуст"));
    }
    let mut tls12 = false;
    let mut tls13 = false;
    for arg in args {
        match arg.as_str() {
            "TLSv1.2" => tls12 = true,
            "TLSv1.3" => tls13 = true,
            "TLSv1" | "TLSv1.1" | "SSLv2" | "SSLv3" => {
                return Err(placed.invalid("proxy_ssl_protocols: TLS ниже 1.2 не принимается"));
            }
            _ => return Err(placed.invalid(format!("proxy_ssl_protocols: {arg}"))),
        }
    }
    if !tls12 && !tls13 {
        return Err(placed.invalid("proxy_ssl_protocols пуст"));
    }
    Ok((tls12, tls13))
}

pub(super) fn parse_cache_valid(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    if args.len() < 2 {
        return Err(placed.invalid("proxy_cache_valid: код и время"));
    }
    let time =
        parse_time(args.last().unwrap()).map_err(|_| placed.invalid("proxy_cache_valid: время"))?;
    let time = check_duration("proxy_cache_valid", time).map_err(|err| placed.wrap(err))?;
    let mut codes = Vec::new();
    let mut any = false;
    for arg in &args[..args.len() - 1] {
        if arg == "any" {
            any = true;
            continue;
        }
        let code: u16 = arg
            .parse()
            .map_err(|_| placed.invalid("proxy_cache_valid: код"))?;
        if !(100..600).contains(&code) {
            return Err(placed.invalid("proxy_cache_valid: код"));
        }
        if !codes.contains(&code) {
            codes.push(code);
        }
    }
    if codes.is_empty() && !any {
        return Err(placed.invalid("proxy_cache_valid: код"));
    }
    if !draft.valid_here {
        draft.cache_valid.clear();
        draft.valid_here = true;
        draft.cache_valid_set = true;
    }
    draft.cache_valid.push(CacheTime { codes, any, time });
    Ok(())
}

pub(super) fn parse_cache_key(
    text: &str,
    known: &HashSet<String>,
    placed: &Placed,
) -> Result<vars::Template, ConfigError> {
    let mut known = known.clone();
    known.insert("proxy_host".to_string());
    vars::parse_template(text, false, &known).map_err(|err| placed.invalid(err))
}

pub(super) fn parse_app_cache(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if draft.cache_local {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    let value = one_string(args, placed)?;
    if value == "off" {
        draft.cache_zone = Some(None);
    } else if zone_name(&value) {
        draft.cache_zone = Some(Some(value));
    } else {
        return Err(placed.invalid(format!("{name}: зона или off")));
    }
    draft.cache_local = true;
    Ok(())
}

pub(super) fn parse_app_cache_valid(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: код и время")));
    }
    let time =
        parse_time(args.last().unwrap()).map_err(|_| placed.invalid(format!("{name}: время")))?;
    let time = check_duration(name, time).map_err(|err| placed.wrap(err))?;
    let mut codes = Vec::new();
    let mut any = false;
    if args.len() == 1 {
        codes.extend_from_slice(&[200, 301, 302]);
    } else {
        for arg in &args[..args.len() - 1] {
            if arg == "any" {
                any = true;
                continue;
            }
            let code: u16 = arg
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: код")))?;
            if !(100..600).contains(&code) {
                return Err(placed.invalid(format!("{name}: код")));
            }
            if !codes.contains(&code) {
                codes.push(code);
            }
        }
        if codes.is_empty() && !any {
            return Err(placed.invalid(format!("{name}: код")));
        }
    }
    if !draft.cache_valid_local {
        draft.cache_valid.clear();
        draft.cache_valid_local = true;
    }
    draft.cache_valid.push(CacheTime { codes, any, time });
    Ok(())
}

pub(super) fn parse_app_cache_methods(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} без аргументов")));
    }
    if !draft.cache_methods_local {
        draft.cache_methods = Some(Vec::new());
        draft.cache_methods_local = true;
    }
    let list = draft.cache_methods.get_or_insert_with(Vec::new);
    for arg in args {
        match arg.as_str() {
            "GET" | "HEAD" | "POST" => {
                if !list.iter().any(|item| item == arg) {
                    list.push(arg.clone());
                }
            }
            _ => return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет"))),
        }
    }
    Ok(())
}

pub(super) fn parse_cache_methods(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("proxy_cache_methods без аргументов"));
    }
    if !draft.methods_here {
        draft.cache_methods = Some(Vec::new());
        draft.methods_here = true;
    }
    let list = draft.cache_methods.get_or_insert_with(Vec::new);
    for arg in args {
        match arg.as_str() {
            "GET" | "HEAD" | "POST" => {
                if !list.iter().any(|item| item == arg) {
                    list.push(arg.clone());
                }
            }
            _ => return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет"))),
        }
    }
    Ok(())
}

/// Разобрать `proxy_cache_bypass`/`proxy_no_cache`: каждый аргумент — свой
/// шаблон со переменными. На уровне, где директива задана, массив заменяет
/// унаследованный целиком; несколько директив одного уровня накапливаются.
/// Некорректная переменная отвергается уже на этапе загрузки конфига.
pub(super) fn parse_cache_predicate(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    values: &mut Vec<vars::Template>,
    here: &mut bool,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен хотя бы один аргумент")));
    }
    let mut known = known.clone();
    known.insert("proxy_host".to_string());
    let mut parsed = Vec::with_capacity(args.len());
    for arg in args {
        parsed.push(vars::parse_template(arg, false, &known).map_err(|err| placed.invalid(err))?);
    }
    if !*here {
        values.clear();
        *here = true;
    }
    values.extend(parsed);
    Ok(())
}

pub(super) fn parse_app_cache_stale(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} без аргументов")));
    }
    if !draft.cache_stale_local {
        draft.cache_stale_error = false;
        draft.cache_stale_timeout = false;
        draft.cache_stale_invalid_header = false;
        draft.cache_stale_updating = false;
        draft.cache_stale_http_500 = false;
        draft.cache_stale_http_502 = false;
        draft.cache_stale_http_503 = false;
        draft.cache_stale_http_504 = false;
        draft.cache_stale_http_403 = false;
        draft.cache_stale_http_404 = false;
        draft.cache_stale_http_429 = false;
        draft.cache_stale_off_local = false;
        draft.cache_stale_local = true;
    }
    let mut off = false;
    for arg in args {
        match arg.as_str() {
            "off" => off = true,
            "error" | "timeout" | "invalid_header" | "updating" | "http_500" | "http_502"
            | "http_503" | "http_504" | "http_403" | "http_404" | "http_429" => {}
            _ => return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет"))),
        }
    }
    if off || draft.cache_stale_off_local {
        draft.cache_stale_off_local = true;
        draft.cache_stale_error = false;
        draft.cache_stale_timeout = false;
        draft.cache_stale_invalid_header = false;
        draft.cache_stale_updating = false;
        draft.cache_stale_http_500 = false;
        draft.cache_stale_http_502 = false;
        draft.cache_stale_http_503 = false;
        draft.cache_stale_http_504 = false;
        draft.cache_stale_http_403 = false;
        draft.cache_stale_http_404 = false;
        draft.cache_stale_http_429 = false;
        return Ok(());
    }
    for arg in args {
        match arg.as_str() {
            "error" => draft.cache_stale_error = true,
            "timeout" => draft.cache_stale_timeout = true,
            "invalid_header" => draft.cache_stale_invalid_header = true,
            "updating" => draft.cache_stale_updating = true,
            "http_500" => draft.cache_stale_http_500 = true,
            "http_502" => draft.cache_stale_http_502 = true,
            "http_503" => draft.cache_stale_http_503 = true,
            "http_504" => draft.cache_stale_http_504 = true,
            "http_403" => draft.cache_stale_http_403 = true,
            "http_404" => draft.cache_stale_http_404 = true,
            "http_429" => draft.cache_stale_http_429 = true,
            _ => unreachable!("terms validated above"),
        }
    }
    Ok(())
}

pub(super) fn parse_cache_stale(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("proxy_cache_use_stale без аргументов"));
    }
    if !draft.stale_here {
        draft.stale_error = false;
        draft.stale_timeout = false;
        draft.stale_invalid_header = false;
        draft.stale_updating = false;
        draft.stale_http_500 = false;
        draft.stale_http_502 = false;
        draft.stale_http_503 = false;
        draft.stale_http_504 = false;
        draft.stale_http_403 = false;
        draft.stale_http_404 = false;
        draft.stale_http_429 = false;
        draft.stale_off_here = false;
        draft.stale_here = true;
    }
    // Сначала проверяем все термины: неизвестный обязан быть ошибкой
    // конфигурации даже рядом с `off` (nginx валидирует каждый аргумент).
    let mut off = false;
    for arg in args {
        match arg.as_str() {
            "off" => off = true,
            "error" | "timeout" | "invalid_header" | "updating" | "http_500" | "http_502"
            | "http_503" | "http_504" | "http_403" | "http_404" | "http_429" => {}
            _ => return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет"))),
        }
    }
    if off || draft.stale_off_here {
        draft.stale_off_here = true;
        draft.stale_error = false;
        draft.stale_timeout = false;
        draft.stale_invalid_header = false;
        draft.stale_updating = false;
        draft.stale_http_500 = false;
        draft.stale_http_502 = false;
        draft.stale_http_503 = false;
        draft.stale_http_504 = false;
        draft.stale_http_403 = false;
        draft.stale_http_404 = false;
        draft.stale_http_429 = false;
        return Ok(());
    }
    for arg in args {
        match arg.as_str() {
            "error" => draft.stale_error = true,
            "timeout" => draft.stale_timeout = true,
            "invalid_header" => draft.stale_invalid_header = true,
            "updating" => draft.stale_updating = true,
            "http_500" => draft.stale_http_500 = true,
            "http_502" => draft.stale_http_502 = true,
            "http_503" => draft.stale_http_503 = true,
            "http_504" => draft.stale_http_504 = true,
            "http_403" => draft.stale_http_403 = true,
            "http_404" => draft.stale_http_404 = true,
            "http_429" => draft.stale_http_429 = true,
            _ => unreachable!("terms validated above"),
        }
    }
    Ok(())
}

fn contains_space_or_control(value: &str) -> bool {
    value.bytes().any(|byte| byte <= 0x20 || byte == 0x7f)
}

pub(super) fn parse_mirror(
    args: &[String],
    placed: &Placed,
    draft: &mut ProxyDraft,
) -> Result<(), ConfigError> {
    let value = one_string(args, placed)?;
    if value == "off" {
        draft.mirror = None;
        return Ok(());
    }
    if value.contains('$') {
        return Err(placed.invalid("mirror есть в nginx, у нас пока нет"));
    }
    let path = value.split('?').next().unwrap_or("");
    if !path.starts_with('/')
        || path.contains('\\')
        || path.bytes().any(|byte| byte == 0)
        || contains_space_or_control(path)
        || path.split('/').any(|part| part == "..")
    {
        return Err(placed.invalid("mirror: URI или off"));
    }
    draft.mirror = Some(value);
    Ok(())
}

pub(super) fn parse_cache_path(
    directive: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
) -> Result<Arc<CacheZone>, ConfigError> {
    let Some(path_text) = args.first() else {
        return Err(placed.invalid(format!("{directive}: путь")));
    };
    if path_text.contains('=') {
        return Err(placed.invalid(format!("{directive}: путь")));
    }
    reject_var_path(path_text, placed, directive)?;
    let path = config_file(base, path_text, placed, directive)?;
    if path
        .components()
        .any(|item| matches!(item, Component::ParentDir))
    {
        return Err(placed.invalid(format!("{directive}: путь")));
    }
    let mut zone_name_text = None;
    let mut declared = None;
    let mut max_size = None;
    // nginx: `inactive` по умолчанию 600s (`ngx_http_file_cache.c:2407`).
    // Прямые `CacheZone::open(..., None, ...)` в тестах это не меняет:
    // None по-прежнему означает «без срока».
    let mut inactive = Some(Duration::from_secs(600));
    let mut inactive_seen = false;
    let mut levels = Vec::new();
    let mut temp_seen = false;
    let mut use_temp_path = true;
    let mut loader_files = None;
    let mut loader_sleep = None;
    let mut loader_threshold = None;
    let mut manager_files = None;
    let mut manager_sleep = None;
    let mut manager_threshold = None;
    let mut min_free = None;
    for arg in &args[1..] {
        if let Some(rest) = arg.strip_prefix("keys_zone=") {
            if zone_name_text.is_some() {
                return Err(placed.invalid("keys_zone повторяется"));
            }
            let Some((name, size)) = rest.split_once(':') else {
                return Err(placed.invalid("keys_zone=имя:размер"));
            };
            if !zone_name(name) {
                return Err(placed.invalid("имя zone"));
            }
            let size = parse_size(size).map_err(|_| placed.invalid("размер zone"))?;
            if size == 0 {
                return Err(placed.invalid("размер zone 0"));
            }
            zone_name_text = Some(name.to_string());
            declared = Some(size);
        } else if let Some(rest) = arg.strip_prefix("max_size=") {
            if max_size.is_some() {
                return Err(placed.invalid("max_size повторяется"));
            }
            let size = parse_size(rest).map_err(|_| placed.invalid("max_size"))?;
            if size == 0 {
                return Err(placed.invalid("max_size 0"));
            }
            max_size = Some(size);
        } else if let Some(rest) = arg.strip_prefix("inactive=") {
            if inactive_seen {
                return Err(placed.invalid("inactive повторяется"));
            }
            inactive_seen = true;
            let time = parse_time(rest).map_err(|_| placed.invalid("inactive"))?;
            if time.is_zero() {
                return Err(placed.invalid("inactive 0"));
            }
            inactive = Some(time);
        } else if let Some(rest) = arg.strip_prefix("loader_files=") {
            if loader_files.is_some() {
                return Err(placed.invalid("loader_files повторяется"));
            }
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!(
                    "loader_files: целое десятичное число без знака и суффикса ({rest})"
                )));
            }
            let files: u64 = rest
                .parse()
                .map_err(|_| placed.invalid(format!("loader_files: вне диапазона u64 ({rest})")))?;
            let files = usize::try_from(files).map_err(|_| {
                placed.invalid(format!("loader_files: вне диапазона usize ({rest})"))
            })?;
            loader_files = Some(files);
        } else if let Some(rest) = arg.strip_prefix("loader_sleep=") {
            if loader_sleep.is_some() {
                return Err(placed.invalid("loader_sleep повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("loader_sleep: не время ({rest})")))?;
            loader_sleep = Some(time);
        } else if let Some(rest) = arg.strip_prefix("loader_threshold=") {
            if loader_threshold.is_some() {
                return Err(placed.invalid("loader_threshold повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("loader_threshold: не время ({rest})")))?;
            loader_threshold = Some(time);
        } else if let Some(rest) = arg.strip_prefix("manager_files=") {
            if manager_files.is_some() {
                return Err(placed.invalid("manager_files повторяется"));
            }
            if rest.is_empty() || !rest.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!(
                    "manager_files: целое десятичное число без знака и суффикса ({rest})"
                )));
            }
            let files: u64 = rest.parse().map_err(|_| {
                placed.invalid(format!("manager_files: вне диапазона u64 ({rest})"))
            })?;
            let files = usize::try_from(files).map_err(|_| {
                placed.invalid(format!("manager_files: вне диапазона usize ({rest})"))
            })?;
            manager_files = Some(files);
        } else if let Some(rest) = arg.strip_prefix("manager_sleep=") {
            if manager_sleep.is_some() {
                return Err(placed.invalid("manager_sleep повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("manager_sleep: не время ({rest})")))?;
            manager_sleep = Some(time);
        } else if let Some(rest) = arg.strip_prefix("manager_threshold=") {
            if manager_threshold.is_some() {
                return Err(placed.invalid("manager_threshold повторяется"));
            }
            let time = parse_time(rest)
                .map_err(|_| placed.invalid(format!("manager_threshold: не время ({rest})")))?;
            manager_threshold = Some(time);
        } else if let Some(rest) = arg.strip_prefix("min_free=") {
            if min_free.is_some() {
                return Err(placed.invalid("min_free повторяется"));
            }
            // `ngx_parse_offset` не принимает знак; `u64::from_str` в Rust
            // допускает ведущий '+', поэтому отвергаем его явно.
            if rest.starts_with(['+', '-']) {
                return Err(placed.invalid(format!("min_free: не размер ({rest})")));
            }
            let size = parse_size(rest)
                .map_err(|_| placed.invalid(format!("min_free: не размер ({rest})")))?;
            min_free = Some(size);
        } else if let Some(rest) = arg.strip_prefix("levels=") {
            if !levels.is_empty() {
                return Err(placed.invalid("levels повторяется"));
            }
            levels = parse_levels(rest)
                .map_err(|_| placed.invalid(format!("{arg} есть в nginx, у нас пока нет")))?;
        } else if let Some(rest) = arg.strip_prefix("use_temp_path=") {
            if temp_seen {
                return Err(placed.invalid("use_temp_path повторяется"));
            }
            temp_seen = true;
            if rest == "on" {
                use_temp_path = true;
            } else if rest == "off" {
                use_temp_path = false;
            } else {
                return Err(placed.invalid("use_temp_path: on или off"));
            }
        } else {
            return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет")));
        }
    }
    let name = zone_name_text.ok_or_else(|| placed.invalid(format!("{directive}: keys_zone")))?;
    let declared = declared.unwrap_or(0);
    let mut zone = CacheZone::open(name, declared, path, max_size, inactive, levels);
    zone.set_use_temp_path(use_temp_path);
    // Свежая зона ещё не опубликована: уникальная ссылка позволяет задать
    // простые поля политики loader до того, как зону начнут разделять локации.
    let policy = Arc::get_mut(&mut zone).expect("свежая CacheZone должна быть уникальной");
    let files = loader_files.unwrap_or(policy.loader_files);
    let sleep = loader_sleep.unwrap_or(policy.loader_sleep);
    let threshold = loader_threshold.unwrap_or(policy.loader_threshold);
    policy.set_loader_policy(files, sleep, threshold);
    let files = manager_files.unwrap_or(policy.manager_files);
    let sleep = manager_sleep.unwrap_or(policy.manager_sleep);
    let threshold = manager_threshold.unwrap_or(policy.manager_threshold);
    policy.set_manager_policy(files, sleep, threshold);
    let bytes = min_free.unwrap_or(policy.min_free_bytes);
    policy.set_min_free(bytes);
    Ok(zone)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CachePathKind {
    Proxy,
    Fastcgi,
    Scgi,
    Uwsgi,
}

impl CachePathKind {
    pub(super) fn bit(self) -> u8 {
        match self {
            Self::Proxy => 1,
            Self::Fastcgi => 2,
            Self::Scgi => 4,
            Self::Uwsgi => 8,
        }
    }
}

/// `proxy_cache_path`, `fastcgi_cache_path`, `scgi_cache_path` и
/// `uwsgi_cache_path` кладут зоны в одну карту. Повтор имени той же
/// директивы — ошибка, даже если путь и размер совпадают. Повтор между
/// разными директивами допустим только если путь и размер `keys_zone`
/// совпадают: тогда остаётся уже открытая зона и один manager.
pub(super) fn remember_cache_zone(
    caches: &mut BTreeMap<String, Arc<CacheZone>>,
    claims: &mut BTreeMap<String, u8>,
    zone: Arc<CacheZone>,
    kind: CachePathKind,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if let Some(existing) = caches.get(zone.name()) {
        let claimed = claims.get(zone.name()).copied().unwrap_or(0);
        if claimed & kind.bit() != 0 {
            return Err(placed.invalid(format!("zone {} повторяется", zone.name())));
        }
        if existing.path() == zone.path() && existing.declared == zone.declared {
            claims.insert(zone.name().to_string(), claimed | kind.bit());
            return Ok(());
        }
        return Err(placed.invalid(format!("zone {} повторяется", zone.name())));
    }
    claims.insert(zone.name().to_string(), kind.bit());
    caches.insert(zone.name().to_string(), zone);
    Ok(())
}

pub(super) fn require_one_app_cache(
    draft: &ProtoDraft,
    location: &BuiltLocation,
    caches: &BTreeMap<String, Arc<CacheZone>>,
    kind: crate::apps::Kind,
    directive: &str,
    pass: &str,
) -> Result<(), ConfigError> {
    if let Some(Some(name)) = &draft.cache_zone {
        if !caches.contains_key(name) {
            return Err(ConfigError::Invalid(format!("нет zone {name}")));
        }
    }
    if draft.cache_local && draft.cache_zone.as_ref().is_some_and(|zone| zone.is_some()) {
        let matched = location
            .app
            .as_ref()
            .is_some_and(|parsed| parsed.kind == kind);
        if !matched {
            return Err(ConfigError::Invalid(format!(
                "{directive}: location без {pass}"
            )));
        }
    }
    Ok(())
}

pub(super) fn require_app_cache_location(
    location: &BuiltLocation,
    caches: &BTreeMap<String, Arc<CacheZone>>,
) -> Result<(), ConfigError> {
    require_one_app_cache(
        &location.app_draft.fastcgi,
        location,
        caches,
        crate::apps::Kind::Fastcgi,
        "fastcgi_cache",
        "fastcgi_pass",
    )?;
    require_one_app_cache(
        &location.app_draft.scgi,
        location,
        caches,
        crate::apps::Kind::Scgi,
        "scgi_cache",
        "scgi_pass",
    )?;
    require_one_app_cache(
        &location.app_draft.uwsgi,
        location,
        caches,
        crate::apps::Kind::Uwsgi,
        "uwsgi_cache",
        "uwsgi_pass",
    )?;
    Ok(())
}

pub(super) fn parse_levels(text: &str) -> Result<Vec<u8>, ()> {
    if text.is_empty() {
        return Err(());
    }
    let mut out = Vec::new();
    for part in text.split(':') {
        let level = match part {
            "1" => 1,
            "2" => 2,
            _ => return Err(()),
        };
        out.push(level);
    }
    let width: usize = out.iter().map(|level| usize::from(*level)).sum();
    if out.is_empty() || out.len() > 3 || width > 32 {
        return Err(());
    }
    Ok(out)
}

pub(super) fn proxy_time(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let value = one_time(args, placed)?;
    check_duration(name, value).map_err(|err| placed.wrap(err))
}

/// `proxy_cache_lock_timeout`/`proxy_cache_lock_age` — msec-поля nginx
/// (`ngx_conf_set_msec_slot`): допускают `0`, миллисекунды и единицы
/// `parse_time` (s/m/h/d/w/M/y). Потолок в 365 дней — только защита
/// таймеров от переполнения, а не nginx-ограничение.
pub(super) fn cache_lock_time(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value > Duration::from_secs(365 * 24 * 60 * 60) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

/// `keepalive_timeout` внутри upstream — msec-слот nginx
/// (`ngx_conf_set_msec_slot` в keepalive-модуле): допускает `0`
/// (без таймаута), миллисекунды и единицы `parse_time`. Потолок 365 дней —
/// защита таймеров, не ограничение nginx.
pub(super) fn upstream_keepalive_time(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value > Duration::from_secs(365 * 24 * 60 * 60) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

pub(super) fn header_token(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

pub(super) fn header_val(
    directive: &str,
    text: &str,
    placed: &Placed,
) -> Result<HeaderVal, ConfigError> {
    if text
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid(format!("{directive}: перевод строки в значении")));
    }
    match text {
        "$proxy_host" => Ok(HeaderVal::ProxyHost),
        "$host" => Ok(HeaderVal::Host),
        "$remote_addr" => Ok(HeaderVal::RemoteAddr),
        "$proxy_add_x_forwarded_for" => Ok(HeaderVal::ForwardedFor),
        other => {
            if let Some(rest) = other.strip_prefix("$http_") {
                if rest.is_empty()
                    || !rest
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                {
                    return Err(placed.invalid(format!("{directive}: $http_")));
                }
                return Ok(HeaderVal::Http(rest.replace('_', "-")));
            }
            if other.contains('$') {
                return Err(placed.invalid(format!(
                    "{directive}: эта переменная есть в nginx, у нас пока нет"
                )));
            }
            Ok(HeaderVal::Literal(other.to_string()))
        }
    }
}

/// `proxy_method`: литерал проверяется как HTTP-token сразу; шаблон
/// (nginx 1.11.6+) разбирается как complex value и проверяется на допустимые
/// литеральные части. Пустое/пробельное/управляющее значение — ошибка.
pub(super) fn parse_proxy_method(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<crate::proxy::ProxyMethod, ConfigError> {
    if text.is_empty() {
        return Err(placed.invalid("proxy_method: пустой метод"));
    }
    if !text.contains('$') {
        let method = hyper::Method::from_bytes(text.as_bytes()).map_err(|_| {
            placed.invalid(format!("proxy_method: недопустимый HTTP-метод ({text})"))
        })?;
        return Ok(crate::proxy::ProxyMethod::Literal(method));
    }
    let template = vars::parse_template(text, false, known)
        .map_err(|message| placed.invalid(format!("proxy_method: {message}")))?;
    if !method_template_literal_ok(text) {
        return Err(placed.invalid("proxy_method: недопустимый HTTP-метод"));
    }
    Ok(crate::proxy::ProxyMethod::Template(template))
}

/// Литеральные куски шаблона метода — только символы HTTP-token (RFC 7230
/// tchar); `$var`/`${var}` пропускаются. Защищает от пробелов и CRLF в
/// request-line (в т.ч. после подстановки).
pub(super) fn method_template_literal_ok(text: &str) -> bool {
    let bytes = text.as_bytes();
    let mut at = 0usize;
    while at < bytes.len() {
        if bytes[at] == b'$' {
            at += 1;
            if at < bytes.len() && bytes[at] == b'{' {
                match text[at..].find('}') {
                    Some(end) => at += end + 1,
                    None => return false,
                }
            } else {
                while at < bytes.len() && (bytes[at].is_ascii_alphanumeric() || bytes[at] == b'_') {
                    at += 1;
                }
            }
            continue;
        }
        if !method_token_byte(bytes[at]) {
            return false;
        }
        at += 1;
    }
    true
}

pub(super) fn method_token_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte)
}

pub(super) fn parse_upstream(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    inherited_resolver: Option<&Arc<crate::dns::Resolver>>,
    inherited_resolver_timeout: Duration,
    http_context: bool,
) -> Result<(String, Arc<Group>, Option<UpstreamZoneDecl>), ConfigError> {
    let name = one_string(args, placed)?;
    if !name
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.')
        || name.contains('$')
    {
        return Err(placed.invalid("имя upstream"));
    }
    let mut specs = Vec::new();
    let mut resolver_spec: Option<ResolverSpec> = None;
    let mut resolver_timeout: Option<Duration> = None;
    let mut resolver_off = false;
    let mut keepalive = 0u32;
    let mut keepalive_set = false;
    let mut keepalive_timeout = None;
    let mut keepalive_time = None;
    let mut keepalive_requests = None;
    let mut balance = None;
    let mut sticky = None;
    let mut zone = None;
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "server" => {
                specs.push(parse_peer(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "resolver" => {
                if !http_context {
                    return Err(placed.invalid("resolver допустим только в http upstream"));
                }
                if resolver_spec.is_some() || resolver_off {
                    return Err(placed.invalid("resolver повторяется"));
                }
                if resolver_is_off(args) {
                    resolver_off = true;
                } else {
                    resolver_spec = Some(parse_resolver(args, &placed)?);
                }
            }
            Stmt::Dir { name, args, .. } if name == "resolver_timeout" => {
                if !http_context {
                    return Err(placed.invalid("resolver_timeout допустим только в http upstream"));
                }
                if resolver_timeout.is_some() {
                    return Err(placed.invalid("resolver_timeout повторяется"));
                }
                resolver_timeout = Some(parse_resolver_timeout(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "keepalive" => {
                if keepalive_set {
                    return Err(placed.invalid("keepalive повторяется"));
                }
                keepalive_set = true;
                keepalive = one_u32(args, &placed)?;
                if keepalive == 0 || keepalive > MAX_CONNECTIONS {
                    return Err(placed.invalid("keepalive вне диапазона"));
                }
            }
            Stmt::Dir { name, args, .. } if name == "keepalive_timeout" => {
                if keepalive_timeout.is_some() {
                    return Err(placed.invalid("keepalive_timeout повторяется"));
                }
                keepalive_timeout = Some(upstream_keepalive_time(name, args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "keepalive_time" => {
                if keepalive_time.is_some() {
                    return Err(placed.invalid("keepalive_time повторяется"));
                }
                keepalive_time = Some(upstream_keepalive_time(name, args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "keepalive_requests" => {
                if keepalive_requests.is_some() {
                    return Err(placed.invalid("keepalive_requests повторяется"));
                }
                let value = one_u32(args, &placed)?;
                if value == 0 {
                    return Err(placed.invalid("keepalive_requests вне диапазона"));
                }
                keepalive_requests = Some(value);
            }
            Stmt::Dir { name, args, .. } if name == "hash" => {
                set_balance(&mut balance, parse_hash(args, &placed)?, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "ip_hash" => {
                if !args.is_empty() {
                    return Err(placed.invalid("ip_hash без аргументов"));
                }
                set_balance(&mut balance, Balance::IpHash, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "least_conn" => {
                if !args.is_empty() {
                    return Err(placed.invalid("least_conn без аргументов"));
                }
                set_balance(&mut balance, Balance::LeastConn, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "random" => {
                set_balance(&mut balance, parse_random(args, &placed)?, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "least_time" => {
                set_balance(&mut balance, parse_least_time(args, &placed)?, &placed)?;
            }
            Stmt::Dir { name, args, .. } if name == "sticky" => {
                if sticky.is_some() {
                    return Err(placed.invalid("sticky повторяется"));
                }
                sticky = Some(parse_sticky(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "zone" => {
                if zone.is_some() {
                    return Err(placed.invalid("zone повторяется"));
                }
                zone = Some(parse_upstream_zone(args, &placed)?);
            }
            other => return Err(reject(other)),
        }
    }
    if specs.is_empty() {
        return Err(placed.invalid("upstream без серверов"));
    }
    // nginx 1.27.3: an upstream-local `resolver` creates its own resolver
    // instance; without one the http-level resolver (and its timeout) is
    // inherited. `resolver_timeout` inside the upstream overrides the timeout
    // of the resolver used by this upstream's dynamic peers.
    let resolver: Option<Arc<crate::dns::Resolver>> = if http_context {
        match (&resolver_spec, resolver_timeout, inherited_resolver) {
            _ if resolver_off => None,
            (Some(spec), local_timeout, _) => Some(Arc::new(crate::dns::Resolver::new(
                crate::dns::ResolverConfig {
                    nameservers: spec.nameservers.clone(),
                    timeout: local_timeout.unwrap_or(inherited_resolver_timeout),
                    ipv6: spec.ipv6,
                    ipv4: spec.ipv4,
                    valid: spec.valid,
                    cache_capacity: crate::dns::ResolverConfig::DEFAULT_CACHE_CAPACITY,
                },
            ))),
            (None, Some(local_timeout), Some(inherited)) => {
                let mut config = inherited.config().clone();
                config.timeout = local_timeout;
                Some(Arc::new(crate::dns::Resolver::new(config)))
            }
            (None, _, Some(inherited)) => Some(Arc::clone(inherited)),
            (None, _, None) => None,
        }
    } else {
        None
    };
    let mut peers = Vec::new();
    for spec in specs {
        let PeerSpec {
            address,
            weight,
            max_fails,
            fail_timeout,
            backup,
            down,
            route,
            resolve,
            service,
            placed,
        } = spec;
        if let Some(service) = service.as_deref() {
            if service.is_empty() {
                return Err(placed.invalid(format!("server {address}: service пуст")));
            }
            if !resolve {
                return Err(placed.invalid(format!("server {address}: service требует resolve")));
            }
            if !http_context {
                return Err(placed.invalid(format!(
                    "server {address}: service допустим только в http upstream"
                )));
            }
        }
        // `resolve` on a numeric address is ignored by nginx (the address is
        // already known); it does not become a DNS-backed slot.
        if let Some(path) = unix_socket_suffix(&address) {
            if !http_context {
                return Err(placed.invalid(format!(
                    "server {address}: unix-сокет поддерживается только в http upstream"
                )));
            }
            if resolve {
                return Err(placed.invalid(format!(
                    "server {address}: resolve несовместим с unix-сокетом"
                )));
            }
            if service.is_some() {
                return Err(
                    placed.invalid(format!("server {address}: service требует доменное имя"))
                );
            }
            if path.is_empty()
                || !path.starts_with('/')
                || path
                    .bytes()
                    .any(|byte| byte == 0 || byte.is_ascii_control())
            {
                return Err(placed.invalid(format!("server {address}: unix:/путь к сокету")));
            }
            peers.push(Peer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0),
                weight,
                max_fails,
                fail_timeout,
                backup,
                down,
                route,
                dynamic: None,
                unix: Some(PathBuf::from(path)),
            });
            continue;
        }
        if !resolve {
            if let Ok(addr) = socket_from_host(&address) {
                peers.push(Peer {
                    addr,
                    weight,
                    max_fails,
                    fail_timeout,
                    backup,
                    down,
                    route,
                    dynamic: None,
                    unix: None,
                });
                continue;
            }
        } else if let Ok(addr) = numeric_socket_with_port(&address, 80) {
            if service.is_some() {
                return Err(
                    placed.invalid(format!("server {address}: service требует доменное имя"))
                );
            }
            peers.push(Peer {
                addr,
                weight,
                max_fails,
                fail_timeout,
                backup,
                down,
                route,
                dynamic: None,
                unix: None,
            });
            continue;
        }
        let Some((host, port)) = hostname_with_port(&address) else {
            return Err(placed.invalid("адрес сервера"));
        };
        if service.is_some() && port.is_some() {
            return Err(placed.invalid(format!("server {address}: service несовместим с портом")));
        }
        let port = port.unwrap_or(80);
        if resolve {
            if !http_context {
                return Err(placed.invalid(format!(
                    "server {address}: resolve допустим только в http upstream"
                )));
            }
            let Some(resolver) = resolver.as_ref() else {
                return Err(placed.invalid(format!(
                    "server {address}: resolve требует resolver в http или upstream"
                )));
            };
            let dynamic = if let Some(service) = service {
                crate::proxy::DynamicPeer::with_service(host, service, Arc::clone(resolver))
            } else {
                crate::proxy::DynamicPeer::new(host, port, Arc::clone(resolver))
            };
            peers.push(Peer {
                addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port),
                weight,
                max_fails,
                fail_timeout,
                backup,
                down,
                route,
                dynamic: Some(dynamic),
                unix: None,
            });
        } else {
            // Without `resolve` the hostname is still resolved once at
            // configuration load with the OS resolver, even if the block (or
            // http) has a `resolver` directive.
            let addrs = os_resolve_host(&host, port)
                .map_err(|err| placed.invalid(format!("адрес сервера {address}: {err}")))?;
            if addrs.is_empty() {
                return Err(placed.invalid(format!("адрес сервера {address}: нет адресов")));
            }
            for addr in addrs {
                peers.push(Peer {
                    addr,
                    weight,
                    max_fails,
                    fail_timeout,
                    backup,
                    down,
                    route: route.clone(),
                    dynamic: None,
                    unix: None,
                });
            }
        }
    }
    Ok((
        name,
        Group::new(
            peers,
            keepalive,
            keepalive_timeout.unwrap_or(Duration::from_secs(60)),
            keepalive_time.unwrap_or(Duration::from_secs(60 * 60)),
            keepalive_requests.unwrap_or(1000),
            balance.unwrap_or(Balance::RoundRobin),
            sticky,
        ),
        zone,
    ))
}

pub(super) struct UpstreamZoneDecl {
    pub(super) name: String,
    pub(super) size: Option<u64>,
    pub(super) placed: Placed,
}

pub(super) fn parse_upstream_zone(
    args: &[String],
    placed: &Placed,
) -> Result<UpstreamZoneDecl, ConfigError> {
    let Some(name) = args.first() else {
        return Err(placed.invalid("zone без имени"));
    };
    if args.len() > 2 {
        return Err(placed.invalid("zone: имя и необязательный размер"));
    }
    if name.is_empty()
        || !name.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
        || name.contains('$')
    {
        return Err(placed.invalid("zone: имя"));
    }
    let size = if let Some(text) = args.get(1) {
        let size =
            parse_size(text).map_err(|_| placed.invalid(format!("zone: не размер ({text})")))?;
        if size == 0 {
            return Err(placed.invalid("zone: размер"));
        }
        Some(size)
    } else {
        None
    };
    Ok(UpstreamZoneDecl {
        name: name.clone(),
        size,
        placed: placed.clone(),
    })
}

pub(super) fn finish_upstream_zones(decls: &[UpstreamZoneDecl]) -> Result<(), ConfigError> {
    let mut sizes = BTreeMap::new();
    for decl in decls {
        let Some(size) = decl.size else {
            continue;
        };
        if let Some(prev) = sizes.get(&decl.name) {
            if *prev != size {
                return Err(decl
                    .placed
                    .invalid(format!("zone {}: размер не совпадает", decl.name)));
            }
        } else {
            sizes.insert(decl.name.clone(), size);
        }
    }
    for decl in decls {
        if !sizes.contains_key(&decl.name) {
            return Err(decl
                .placed
                .invalid(format!("zone {}: нужен размер", decl.name)));
        }
    }
    Ok(())
}

pub(super) fn set_balance(
    slot: &mut Option<Balance>,
    next: Balance,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if slot.is_some() {
        return Err(placed.invalid("в upstream один способ выбора"));
    }
    *slot = Some(next);
    Ok(())
}

pub(super) fn parse_hash(args: &[String], placed: &Placed) -> Result<Balance, ConfigError> {
    let key = match args.first().map(String::as_str) {
        Some("$request_uri") => HashKey::RequestUri,
        Some("$uri") => HashKey::Uri,
        Some("$remote_addr") => HashKey::RemoteAddr,
        Some(other) if other.starts_with("$arg_") => {
            let name = &other[5..];
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(placed.invalid("hash: аргумент"));
            }
            HashKey::Arg(name.to_string())
        }
        Some(_) => return Err(placed.invalid("hash: эта переменная есть в nginx, у нас пока нет")),
        None => return Err(placed.invalid("hash: ключ")),
    };
    let consistent = match args.get(1).map(String::as_str) {
        None => false,
        Some("consistent") if args.len() == 2 => true,
        _ => return Err(placed.invalid("hash: consistent")),
    };
    Ok(Balance::Hash { key, consistent })
}

pub(super) fn parse_random(args: &[String], placed: &Placed) -> Result<Balance, ConfigError> {
    let two = match args {
        [] => RandomTwo::No,
        [word] if word == "two" => RandomTwo::Conn,
        [word, second] if word == "two" && second == "least_conn" => RandomTwo::Conn,
        [word, second] if word == "two" && second == "least_time=header" => RandomTwo::Header,
        [word, second] if word == "two" && second == "least_time=last_byte" => RandomTwo::LastByte,
        _ => return Err(placed.invalid("random")),
    };
    Ok(Balance::Random { two })
}

pub(super) fn parse_least_time(args: &[String], placed: &Placed) -> Result<Balance, ConfigError> {
    let (mode, rest) = match args {
        [mode] => (mode.as_str(), None),
        [mode, inflight] if inflight == "inflight" => (mode.as_str(), Some(())),
        _ => return Err(placed.invalid("least_time")),
    };
    let last_byte = match mode {
        "header" => false,
        "last_byte" => true,
        _ => return Err(placed.invalid("least_time")),
    };
    Ok(Balance::LeastTime {
        last_byte,
        inflight: rest.is_some(),
    })
}

pub(super) fn parse_sticky(args: &[String], placed: &Placed) -> Result<Sticky, ConfigError> {
    let Some(kind) = args.first() else {
        return Err(placed.invalid("sticky"));
    };
    if kind == "learn" {
        return Err(placed.invalid("sticky learn: есть в nginx, у нас пока нет"));
    }
    if kind == "route" {
        return parse_sticky_route(args, placed);
    }
    if kind != "cookie" {
        return Err(placed.invalid("sticky"));
    }
    let Some(name) = args.get(1) else {
        return Err(placed.invalid("sticky cookie: имя"));
    };
    if !cookie_token(name) {
        return Err(placed.invalid("sticky cookie: имя"));
    }
    let mut sticky = Sticky::Cookie {
        name: name.clone(),
        max_age: None,
        domain: None,
        path: None,
        httponly: false,
        secure: false,
        samesite: None,
    };
    let Sticky::Cookie {
        max_age,
        domain,
        path,
        httponly,
        secure,
        samesite,
        ..
    } = &mut sticky
    else {
        unreachable!("cookie branch");
    };
    for arg in &args[2..] {
        if arg == "httponly" {
            *httponly = true;
            continue;
        }
        if arg == "secure" {
            *secure = true;
            continue;
        }
        let Some((key, value)) = arg.split_once('=') else {
            return Err(placed.invalid(format!("sticky: {arg}")));
        };
        if value.is_empty() || value.bytes().any(bad_cookie_byte) {
            return Err(placed.invalid(format!("sticky: {key}")));
        }
        match key {
            "expires" => {
                let parsed = parse_time(value).map_err(|_| placed.invalid("sticky: expires"))?;
                let secs = parsed.as_secs();
                if secs == 0 || secs > 366 * 24 * 60 * 60 {
                    return Err(placed.invalid("sticky: expires"));
                }
                *max_age = Some(secs);
            }
            "domain" => *domain = Some(value.to_string()),
            "path" => *path = Some(value.to_string()),
            "samesite" => {
                *samesite = Some(match value {
                    "strict" => "Strict".to_string(),
                    "lax" => "Lax".to_string(),
                    "none" => "None".to_string(),
                    _ => return Err(placed.invalid("sticky: samesite")),
                });
            }
            _ => return Err(placed.invalid(format!("sticky: {key}"))),
        }
    }
    Ok(sticky)
}

pub(super) fn parse_sticky_route(args: &[String], placed: &Placed) -> Result<Sticky, ConfigError> {
    if args.len() != 2 {
        return Err(placed.invalid("sticky route"));
    }
    let variable = args[1].as_str();
    let key = match variable {
        "$request_uri" => RouteKey::RequestUri,
        "$uri" => RouteKey::Uri,
        "$remote_addr" => RouteKey::RemoteAddr,
        other if other.starts_with("$arg_") || other.starts_with("$cookie_") => {
            let name = if let Some(name) = other.strip_prefix("$arg_") {
                name
            } else {
                other.strip_prefix("$cookie_").unwrap_or("")
            };
            if name.is_empty()
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            {
                return Err(placed.invalid("sticky route"));
            }
            if other.starts_with("$arg_") {
                RouteKey::Arg(name.to_string())
            } else {
                RouteKey::Cookie(name.to_string())
            }
        }
        other if other.starts_with('$') => {
            return Err(placed.invalid("sticky route: эта переменная есть в nginx, у нас пока нет"));
        }
        _ => return Err(placed.invalid("sticky route")),
    };
    Ok(Sticky::Route(key))
}

pub(super) fn cookie_token(text: &str) -> bool {
    !text.is_empty()
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
}

pub(super) fn bad_cookie_byte(byte: u8) -> bool {
    byte == b'\r' || byte == b'\n' || byte == b';' || byte == b' ' || byte == 0
}

pub(super) struct PeerSpec {
    pub(super) address: String,
    pub(super) weight: u32,
    pub(super) max_fails: u32,
    pub(super) fail_timeout: Duration,
    pub(super) backup: bool,
    pub(super) down: bool,
    pub(super) route: Option<String>,
    pub(super) resolve: bool,
    pub(super) service: Option<String>,
    pub(super) placed: Placed,
}

pub(super) fn parse_peer(args: &[String], placed: &Placed) -> Result<PeerSpec, ConfigError> {
    let Some(address) = args.first() else {
        return Err(placed.invalid("server без адреса"));
    };
    let mut weight = 1u32;
    let mut max_fails = 1u32;
    let mut fail_timeout = Duration::from_secs(10);
    let mut backup = false;
    let mut down = false;
    let mut route = None;
    let mut resolve = false;
    let mut service = None;
    for arg in &args[1..] {
        if arg == "backup" {
            backup = true;
            continue;
        }
        if arg == "down" {
            down = true;
            continue;
        }
        if arg == "resolve" {
            resolve = true;
            continue;
        }
        let Some((key, value)) = arg.split_once('=') else {
            return Err(placed.invalid(format!("server: {arg}")));
        };
        match key {
            "weight" => {
                weight = value
                    .parse()
                    .map_err(|_| placed.invalid("server: weight"))?;
                if weight == 0 || weight > 10_000 {
                    return Err(placed.invalid("server: weight"));
                }
            }
            "max_fails" => {
                max_fails = value
                    .parse()
                    .map_err(|_| placed.invalid("server: max_fails"))?;
            }
            "fail_timeout" => {
                let parsed =
                    parse_time(value).map_err(|_| placed.invalid("server: fail_timeout"))?;
                // nginx `ngx_conf_set_msec_slot`: допускает 0 и доли секунды
                // (`250ms`), в отличие от обычных таймаутов >=1s.
                if parsed > Duration::from_secs(365 * 24 * 60 * 60) {
                    return Err(placed.invalid("fail_timeout: время больше 365 дней"));
                }
                fail_timeout = parsed;
            }
            "route" => {
                if !cookie_token(value) {
                    return Err(placed.invalid("server: route"));
                }
                route = Some(value.to_string());
            }
            "service" => {
                if service.is_some() {
                    return Err(placed.invalid("server: service повторяется"));
                }
                if value.is_empty() {
                    return Err(placed.invalid("server: service пуст"));
                }
                service = Some(value.to_string());
            }
            _ => return Err(placed.invalid(format!("server: {key}"))),
        }
    }
    Ok(PeerSpec {
        address: address.clone(),
        weight,
        max_fails,
        fail_timeout,
        backup,
        down,
        route,
        resolve,
        service,
        placed: placed.clone(),
    })
}

pub(super) fn parse_proxy_pass(
    args: &[String],
    placed: &Placed,
) -> Result<ParsedPass, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid("переменные в proxy_pass есть в nginx, у нас пока нет"));
    }
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("http://") {
        (false, rest)
    } else {
        return Err(placed.invalid("proxy_pass: http:// или https://адрес"));
    };
    if rest.is_empty() || rest.contains('@') {
        return Err(placed.invalid("proxy_pass: адрес"));
    }
    let (authority, uri) = match rest.split_once('/') {
        Some((authority, path)) => (authority, Some(format!("/{path}"))),
        None => (rest, None),
    };
    if let Some(uri) = &uri {
        if uri.contains('?')
            || uri.contains('\\')
            || uri.bytes().any(|byte| byte == 0)
            || contains_space_or_control(uri)
        {
            return Err(placed.invalid("proxy_pass: путь"));
        }
        if uri.split('/').any(|part| part == "..") {
            return Err(placed.invalid("proxy_pass: путь"));
        }
    }
    let default_port = if tls { 443 } else { 80 };
    let target = if let Ok(addr) = socket_with_port(authority, default_port) {
        PassTarget::Addr(addr)
    } else if let Some((host, port)) = hostname_with_port(authority) {
        match port {
            // A bare name may refer to an upstream group defined in `http`.
            // When no such group exists it is a hostname on the scheme's
            // default port (resolved at load time or through `resolver`).
            None => PassTarget::Name(host),
            Some(port) => PassTarget::Host { host, port },
        }
    } else {
        return Err(placed.invalid("proxy_pass: адрес или upstream"));
    };
    let tls_host = match &target {
        PassTarget::Addr(_) => authority_host(authority),
        PassTarget::Name(name) => name.clone(),
        PassTarget::Host { host, .. } => host.clone(),
    };
    let host_label = match &target {
        PassTarget::Addr(addr) => {
            let host = authority_host(authority);
            let host = if host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host}]")
            } else {
                host
            };
            if addr.port() == default_port {
                host
            } else {
                format!("{host}:{}", addr.port())
            }
        }
        PassTarget::Name(name) => name.clone(),
        PassTarget::Host { host, port } => {
            if *port == default_port {
                host.clone()
            } else {
                format!("{host}:{port}")
            }
        }
    };
    Ok(ParsedPass {
        target,
        uri,
        tls,
        tls_host,
        host_label,
        raw,
    })
}

/// Хост из authority без порта и квадратных скобок IPv6 (логическое имя).
pub(super) fn authority_host(authority: &str) -> String {
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, _)) = rest.split_once(']') {
            return host.to_string();
        }
    }
    if let Ok(addr) = authority.parse::<SocketAddr>() {
        return addr.ip().to_string();
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() && port.parse::<u16>().is_ok() => host.to_string(),
        _ => authority.to_string(),
    }
}

pub(super) fn upstream_name(text: &str) -> bool {
    !text.is_empty()
        && !text.contains(':')
        && text.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-' || byte == b'.'
        })
}

pub(super) fn socket_from_host(text: &str) -> Result<SocketAddr, ()> {
    socket_with_port(text, 80)
}

pub(super) fn socket_with_port(text: &str, default_port: u16) -> Result<SocketAddr, ()> {
    if let Ok(addr) = numeric_socket_with_port(text, default_port) {
        return Ok(addr);
    }
    // Legacy literal behaviour for the bare name `localhost`: without an
    // explicit `resolve` it is a static loopback address, not a hostname.
    let (host, port) = if let Some((host, port)) = text.rsplit_once(':') {
        (host, port.parse::<u16>().map_err(|_| ())?)
    } else {
        (text, default_port)
    };
    if host.eq_ignore_ascii_case("localhost") {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    Err(())
}

/// Strict numeric `ip:port` / `[ipv6]:port` parser (no `localhost` special
/// case) used to decide whether `server ... resolve` refers to a DNS name.
pub(super) fn numeric_socket_with_port(text: &str, default_port: u16) -> Result<SocketAddr, ()> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Ok(addr);
    }
    if let Some(host) = text
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
    {
        let ip: IpAddr = host.parse().map_err(|_| ())?;
        return Ok(SocketAddr::new(ip, default_port));
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, default_port));
    }
    Err(())
}

pub(super) const RESOLVER_MAX_TIME_SECS: u64 = 365 * 24 * 60 * 60;

/// `resolver off;` disables an inherited resolver (nginx 1.27.3+).
pub(super) fn resolver_is_off(args: &[String]) -> bool {
    args.len() == 1 && args[0] == "off"
}

pub(super) fn parse_resolver(
    args: &[String],
    placed: &Placed,
) -> Result<ResolverSpec, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("resolver: требуется адрес DNS-сервера"));
    }
    let mut nameservers = Vec::new();
    let mut ipv6 = true;
    let mut ipv4 = true;
    let mut valid = None;
    let mut seen_valid = false;
    let mut seen_ipv6 = false;
    let mut seen_ipv4 = false;
    for arg in args {
        if let Some((key, value)) = arg.split_once('=') {
            match key {
                "valid" => {
                    if seen_valid {
                        return Err(placed.invalid("resolver: valid= уже задан"));
                    }
                    seen_valid = true;
                    let parsed = parse_time(value)
                        .map_err(|_| placed.invalid(format!("resolver: valid= ({value})")))?;
                    if parsed > Duration::from_secs(RESOLVER_MAX_TIME_SECS) {
                        return Err(placed.invalid("resolver: valid= больше 365 дней"));
                    }
                    valid = Some(parsed);
                }
                "ipv6" => {
                    if seen_ipv6 {
                        return Err(placed.invalid("resolver: ipv6= уже задан"));
                    }
                    seen_ipv6 = true;
                    ipv6 = match value {
                        "on" => true,
                        "off" => false,
                        _ => return Err(placed.invalid(format!("resolver: ipv6={value}"))),
                    };
                }
                "ipv4" => {
                    if seen_ipv4 {
                        return Err(placed.invalid("resolver: ipv4= уже задан"));
                    }
                    seen_ipv4 = true;
                    ipv4 = match value {
                        "on" => true,
                        "off" => false,
                        _ => return Err(placed.invalid(format!("resolver: ipv4={value}"))),
                    };
                }
                "status_zone" => {
                    return Err(
                        placed.invalid("resolver: status_zone: есть в nginx, у нас пока нет")
                    );
                }
                _ => {
                    return Err(placed.invalid(format!("resolver: неизвестный параметр ({key})")));
                }
            }
            continue;
        }
        match parse_nameserver(arg) {
            Ok(addr) => nameservers.push(addr),
            Err(()) => {
                return Err(placed.invalid(format!("resolver: адрес DNS-сервера ({arg})")));
            }
        }
    }
    if nameservers.is_empty() {
        return Err(placed.invalid("resolver: требуется хотя бы один адрес DNS-сервера"));
    }
    if !ipv4 && !ipv6 {
        return Err(placed.invalid("resolver: ipv4=off и ipv6=off одновременно не поддерживаются"));
    }
    Ok(ResolverSpec {
        nameservers,
        ipv6,
        ipv4,
        valid,
    })
}

pub(super) fn parse_resolver_timeout(
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value = parse_time(&text)
        .map_err(|_| placed.invalid(format!("resolver_timeout: не время ({text})")))?;
    if value.is_zero() {
        return Err(placed.invalid("resolver_timeout: должен быть больше 0"));
    }
    if value > Duration::from_secs(RESOLVER_MAX_TIME_SECS) {
        return Err(placed.invalid("resolver_timeout: больше 365 дней"));
    }
    Ok(value)
}

/// A `resolver` nameserver: `ip`, `ip:port`, `[ipv6]`, `[ipv6]:port` or a bare
/// IPv6 address. The default port is 53. Hostnames are not accepted, like
/// nginx's resolver directive.
pub(super) fn parse_nameserver(text: &str) -> Result<SocketAddr, ()> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return if addr.port() == 0 { Err(()) } else { Ok(addr) };
    }
    if let Ok(ip) = text.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 53));
    }
    if let Some(rest) = text.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let ip: IpAddr = host.parse().map_err(|_| ())?;
            let port = if tail.is_empty() {
                53
            } else {
                let port = tail.strip_prefix(':').ok_or(())?;
                let port: u16 = port.parse().map_err(|_| ())?;
                if port == 0 {
                    return Err(());
                }
                port
            };
            return Ok(SocketAddr::new(ip, port));
        }
    }
    Err(())
}

/// ASCII hostname accepted by the literal `proxy_pass`/upstream parser. Names
/// are passed to the DNS core (which normalizes case and the trailing dot).
pub(super) fn valid_dns_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    })
}

/// Split a literal `host`/`host:port` authority. Returns the hostname and the
/// optional explicit port. IPv6 literals and numeric IPv4 addresses are handled
/// by [`socket_with_port`] before this helper is consulted.
pub(super) fn hostname_with_port(text: &str) -> Option<(String, Option<u16>)> {
    if text.is_empty() || text.starts_with('[') {
        return None;
    }
    let (host, port) = match text.rsplit_once(':') {
        Some((host, port)) => {
            if port.is_empty() {
                return None;
            }
            let port: u16 = port.parse().ok()?;
            if port == 0 {
                return None;
            }
            (host, Some(port))
        }
        None => (text, None),
    };
    if !valid_dns_host(host) {
        return None;
    }
    Some((host.to_string(), port))
}

/// Startup OS lookup with a fallback for absolute FQDNs. nginx accepts a
/// trailing dot, but some `getaddrinfo` setups (notably minimal container
/// `/etc/hosts` files without a `localhost.` alias) reject the dotted form
/// even though the same name without the root dot resolves. Retry the name
/// without exactly one trailing dot only when the verbatim lookup fails or
/// returns no addresses; malformed `name..` and the root `.` are untouched.
/// If the fallback also fails, keep the error from the original lookup.
pub(super) fn os_resolve_host_with<F>(host: &str, mut lookup: F) -> std::io::Result<Vec<SocketAddr>>
where
    F: FnMut(&str) -> std::io::Result<Vec<SocketAddr>>,
{
    let first = lookup(host);
    if matches!(&first, Ok(addrs) if !addrs.is_empty()) {
        return first;
    }
    let Some(stripped) = host
        .strip_suffix('.')
        .filter(|name| !name.is_empty() && !name.ends_with('.'))
    else {
        return first;
    };
    match lookup(stripped) {
        Ok(addrs) if !addrs.is_empty() => Ok(addrs),
        _ => first,
    }
}

/// Startup system resolution of a hostname: collect every A/AAAA address,
/// IPv4 first (stable) for deterministic round-robin, and deduplicate.
pub(super) fn os_resolve_host(host: &str, port: u16) -> std::io::Result<Vec<SocketAddr>> {
    os_resolve_host_with(host, |name| {
        let mut addrs: Vec<SocketAddr> = (name, port).to_socket_addrs()?.collect();
        addrs.sort_by_key(|addr| addr.is_ipv6());
        addrs.dedup();
        Ok(addrs)
    })
}

/// Действующий набор `proxy_redirect` для location.
///
/// Как в nginx (`ngx_http_proxy_merge_loc_conf`): без единой директивы во
/// всей цепочке контекстов действует неявный `default` от `proxy_pass`;
/// явные правила уровня заменяют унаследованный набор целиком; `off`
/// (пустой список) отключает и неявный `default`.
pub(super) fn redirect_rules(
    kind: &LocationKind,
    pass_raw: &str,
    has_uri: bool,
    draft: &ProxyDraft,
) -> Vec<crate::proxy::RewriteRule> {
    let default = || {
        let (pattern, replacement) = if has_uri {
            let location = match kind {
                LocationKind::Prefix { path, .. } => path.as_str(),
                LocationKind::Exact(path) => path.as_str(),
                LocationKind::Regex { .. } => "",
            };
            (pass_raw.to_string(), location.to_string())
        } else {
            (format!("{pass_raw}/"), "/".to_string())
        };
        crate::proxy::RewriteRule::Text {
            pattern: vars::Template::literal(pattern),
            replacement: vars::Template::literal(replacement),
        }
    };
    match &draft.redirects {
        None => vec![default()],
        Some(items) => items
            .iter()
            .map(|item| match item {
                crate::proxy::ProxyRedirect::Default => default(),
                crate::proxy::ProxyRedirect::Rule(rule) => rule.clone(),
            })
            .collect(),
    }
}

/// A literal hostname target. Without a `resolver` the system resolver is
/// consulted once at configuration time and every returned A/AAAA address is
/// kept (IPv4 first). With a `resolver` no OS lookup is made: the async DNS
/// core resolves the name per request and caches it for the DNS TTL.
pub(super) fn build_host_target(
    host: String,
    port: u16,
    resolver: Option<&Arc<crate::dns::Resolver>>,
) -> Result<Target, ConfigError> {
    let static_addrs = if resolver.is_some() {
        Vec::new()
    } else {
        let addrs = os_resolve_host(&host, port)
            .map_err(|err| ConfigError::Invalid(format!("не удалось разрешить {host}: {err}")))?;
        if addrs.is_empty() {
            return Err(ConfigError::Invalid(format!(
                "имя {host} не разрешается в адрес"
            )));
        }
        addrs
    };
    Ok(Target::Host(HostTarget::new(host, port, static_addrs)))
}

pub(super) fn build_proxy(
    kind: &LocationKind,
    pass: ParsedPass,
    draft: &ProxyDraft,
    upstreams: &BTreeMap<String, Arc<Group>>,
    caches: &BTreeMap<String, Arc<CacheZone>>,
) -> Result<Proxy, ConfigError> {
    if matches!(kind, LocationKind::Regex { .. }) && pass.uri.is_some() {
        return Err(ConfigError::Invalid(
            "proxy_pass с путём в регулярном location не задаётся".into(),
        ));
    }
    let ParsedPass {
        target: pass_target,
        uri,
        tls,
        tls_host,
        host_label,
        raw: pass_raw,
    } = pass;
    let redirects = redirect_rules(kind, &pass_raw, uri.is_some(), draft);
    let default_port = if tls { 443 } else { 80 };
    let target = match pass_target {
        PassTarget::Addr(addr) => Target::Addr(addr),
        PassTarget::Name(ref name) => {
            if let Some(group) = upstreams.get(name.as_str()) {
                Target::Group(group.clone())
            } else if valid_dns_host(name) {
                // nginx treats a bare proxy_pass name without an upstream
                // group as a hostname on the scheme's default port.
                build_host_target(name.clone(), default_port, draft.resolver.as_ref())?
            } else {
                return Err(ConfigError::Invalid(format!("нет upstream {name}")));
            }
        }
        PassTarget::Host { ref host, port } => {
            build_host_target(host.clone(), port, draft.resolver.as_ref())?
        }
    };
    let seconds = Duration::from_secs(60);
    let cache = if draft.cache_off {
        None
    } else if let Some(name) = &draft.cache_zone {
        Some(
            caches
                .get(name)
                .cloned()
                .ok_or_else(|| ConfigError::Invalid(format!("нет zone {name}")))?,
        )
    } else {
        None
    };
    if draft.ssl_certificate.is_some() != draft.ssl_certificate_key.is_some() {
        return Err(ConfigError::Invalid(
            "proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе".into(),
        ));
    }
    let tls_profile = if tls {
        let verify = draft.ssl_verify.unwrap_or(true);
        if !verify && draft.ssl_trusted_certificate.is_some() {
            return Err(ConfigError::Invalid(
                "proxy_ssl_trusted_certificate несовместим с proxy_ssl_verify off".into(),
            ));
        }
        let (tls12, tls13) = draft.ssl_protocols.unwrap_or((true, true));
        let effective_name = draft.ssl_name.clone().unwrap_or_else(|| tls_host.clone());
        let profile = crate::tls::build_client_profile(crate::tls::ClientTlsRequest {
            name: effective_name,
            server_name: draft.ssl_server_name.unwrap_or(false),
            verify,
            trusted: draft.ssl_trusted_certificate.clone(),
            tls12,
            tls13,
            client_cert: draft.ssl_certificate.clone(),
            client_key: draft.ssl_certificate_key.clone(),
            session_reuse: draft.ssl_session_reuse.unwrap_or(true),
            ciphers: None,
            crl: None,
            http2: false,
            alpn: None,
            owner: crate::tls::TlsClientOwner::Proxy,
        })
        .map_err(ConfigError::Invalid)?;
        Some(Arc::new(profile))
    } else {
        None
    };
    let mirror = draft.mirror.clone().map(|uri| MirrorTo {
        uri,
        pass_body: draft.mirror_body.unwrap_or(true),
    });
    // nginx `ngx_http_proxy_merge_loc_conf`: значения по умолчанию и проверки
    // buffer_size / bufs / busy_buffers_size / temp_file_write_size /
    // max_temp_file_size. Ошибки не зависят от proxy_buffering on|off.
    let buffer_size = draft.buffer_size.unwrap_or(4096);
    let buffers_count = draft.buffers_count.unwrap_or(8);
    let buffers_size = draft.buffers_size.unwrap_or(4096);
    if buffers_count < 2 {
        return Err(ConfigError::Invalid(
            "there must be at least 2 \"proxy_buffers\"".into(),
        ));
    }
    // Как в nginx: размер «буфера» для проверок — максимум из
    // proxy_buffer_size и размера одного proxy_buffers.
    let size = buffer_size.max(buffers_size);
    let busy_buffers_size = draft
        .busy_buffers_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if busy_buffers_size < size {
        return Err(ConfigError::Invalid(
            "\"proxy_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"".into(),
        ));
    }
    if busy_buffers_size > buffers_count.saturating_sub(1).saturating_mul(buffers_size) {
        return Err(ConfigError::Invalid(
            "\"proxy_busy_buffers_size\" must be less than the size of all \"proxy_buffers\" minus one buffer".into(),
        ));
    }
    let temp_file_write_size = draft
        .temp_file_write_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if temp_file_write_size < size {
        return Err(ConfigError::Invalid(
            "\"proxy_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"".into(),
        ));
    }
    let max_temp_file_size = draft.max_temp_file_size.unwrap_or(1024 * 1024 * 1024);
    if max_temp_file_size != 0 && max_temp_file_size < size as u64 {
        return Err(ConfigError::Invalid(
            "\"proxy_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"proxy_buffer_size\" and one of the \"proxy_buffers\"".into(),
        ));
    }
    let (temp_path, temp_levels) = match draft.temp_path.clone() {
        Some((path, levels)) => (path, levels),
        None => (
            crate::proxy::default_temp_path().map_err(|error| {
                ConfigError::Invalid(format!(
                    "proxy_temp_path: не удалось создать временный каталог: {error}"
                ))
            })?,
            vec![1, 2],
        ),
    };
    // use_temp_path=on: кэш кладёт свои временные файлы записи в тот же
    // temp-каталог, что и буферизация upstream-а.
    if let Some(cache) = &cache {
        cache.set_temp_dir(temp_path.clone(), temp_levels.clone());
    }
    // ngx_http_upstream_hide_headers_hash: дефолтный nginx hide-список минус
    // proxy_pass_header, затем явные proxy_hide_header (явный hide сильнее).
    let mut hide: Vec<String> = crate::proxy::DEFAULT_HIDE_HEADERS
        .iter()
        .filter(|field| {
            !draft
                .pass_headers
                .iter()
                .any(|passed| passed.eq_ignore_ascii_case(field))
        })
        .map(|field| (*field).to_string())
        .collect();
    for field in &draft.hide {
        if !hide.iter().any(|hidden| hidden.eq_ignore_ascii_case(field)) {
            hide.push(field.clone());
        }
    }
    Ok(Proxy {
        target,
        resolver: draft.resolver.clone(),
        tls: tls_profile,
        uri,
        headers: draft.headers.clone(),
        headers_custom: !draft.headers.is_empty(),
        hide,
        method: draft.method.clone(),
        set_body: draft.set_body.clone(),
        pass_request_headers: draft.pass_request_headers.unwrap_or(true),
        pass_request_body: draft.pass_request_body.unwrap_or(true),
        pass_trailers: draft.pass_trailers.unwrap_or(false),
        ignore_headers: draft.ignore_headers,
        redirects,
        cookie_domains: draft.cookie_domains.clone().unwrap_or_default(),
        cookie_paths: draft.cookie_paths.clone().unwrap_or_default(),
        cookie_flags: draft.cookie_flags.clone().unwrap_or_default(),
        connect_timeout: draft.connect.unwrap_or(seconds),
        read_timeout: draft.read.unwrap_or(seconds),
        send_timeout: draft.send.unwrap_or(seconds),
        http_11: draft.http_11.unwrap_or(false),
        next_error: draft.next_error,
        next_timeout: draft.next_timeout,
        next_invalid_header: draft.next_invalid_header,
        next_non_idempotent: draft.next_non_idempotent,
        next_status: draft.next_status.clone(),
        intercept_errors: draft.intercept_errors.unwrap_or(false),
        ignore_client_abort: draft.ignore_client_abort.unwrap_or(false),
        next_upstream_timeout: draft.next_upstream_timeout.unwrap_or(Duration::ZERO),
        next_upstream_tries: draft.next_upstream_tries.unwrap_or(0),
        limit_rate: draft.limit_rate.unwrap_or(0),
        force_ranges: draft.force_ranges.unwrap_or(false),
        bind: draft.bind.clone().flatten(),
        bind_transparent: draft.bind.as_ref().and_then(|item| item.as_ref()).is_some()
            && draft.bind_transparent,
        socket_keepalive: draft.socket_keepalive.unwrap_or(false),
        host_label,
        cache,
        cache_key: draft
            .cache_key
            .clone()
            .unwrap_or_else(crate::proxy::default_cache_key),
        cache_valid: draft.cache_valid.clone(),
        cache_valid_explicit: draft.cache_valid_set,
        cache_methods: crate::proxy::cache_methods(&draft.cache_methods),
        cache_bypass: draft.cache_bypass.clone(),
        cache_no_cache: draft.cache_no_cache.clone(),
        cache_min_uses: draft.cache_min_uses.unwrap_or(1),
        cache_convert_head: draft.cache_convert_head.unwrap_or(true),
        cache_lock: draft.cache_lock.unwrap_or(false),
        cache_lock_timeout: draft.cache_lock_timeout.unwrap_or(Duration::from_secs(5)),
        cache_lock_age: draft.cache_lock_age.unwrap_or(Duration::from_secs(5)),
        cache_max_range_offset: draft.cache_max_range_offset,
        stale_error: draft.stale_error,
        stale_timeout: draft.stale_timeout,
        stale_invalid_header: draft.stale_invalid_header,
        stale_updating: draft.stale_updating,
        stale_http_500: draft.stale_http_500,
        stale_http_502: draft.stale_http_502,
        stale_http_503: draft.stale_http_503,
        stale_http_504: draft.stale_http_504,
        stale_http_403: draft.stale_http_403,
        stale_http_404: draft.stale_http_404,
        stale_http_429: draft.stale_http_429,
        cache_revalidate: draft.cache_revalidate.unwrap_or(false),
        cache_background_update: draft.cache_background_update.unwrap_or(false),
        mirror,
        buffers: crate::proxy::ProxyBuffers {
            buffering: draft.buffering.unwrap_or(true),
            request_buffering: draft.request_buffering.unwrap_or(true),
            buffer_size,
            buffers: buffers_count,
            buffer_unit_size: buffers_size,
            busy_buffers_size,
            max_temp_file_size,
            temp_file_write_size,
            temp_path,
            temp_levels,
        },
        stats: Arc::new(crate::proxy::ProxyStats::default()),
    })
}
