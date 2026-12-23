use super::*;

#[derive(Clone)]
pub(super) struct GrpcDraft {
    pub(super) headers: Vec<SetHeader>,
    pub(super) headers_local: bool,
    pub(super) hide: Vec<String>,
    pub(super) hide_local: bool,
    pub(super) pass_headers: Vec<String>,
    pub(super) pass_headers_local: bool,
    pub(super) ignore_headers: u32,
    pub(super) ignore_headers_local: bool,
    pub(super) intercept_errors: Option<bool>,
    pub(super) intercept_errors_local: bool,
    pub(super) bind: Option<Option<crate::proxy::ProxyBind>>,
    pub(super) bind_local: bool,
    pub(super) socket_keepalive: Option<bool>,
    pub(super) socket_keepalive_local: bool,
    pub(super) connect: Option<Duration>,
    pub(super) read: Option<Duration>,
    pub(super) send: Option<Duration>,
    pub(super) next_error: bool,
    pub(super) next_timeout: bool,
    pub(super) next_non_idempotent: bool,
    pub(super) server_name: Option<bool>,
    pub(super) ssl_name: Option<String>,
    pub(super) ssl_name_template: Option<vars::Template>,
    pub(super) ssl_verify: Option<bool>,
    pub(super) protocols: Option<(bool, bool)>,
    pub(super) protocols_local: bool,
    pub(super) trusted: Option<PathBuf>,
    pub(super) certificate: Option<PathBuf>,
    pub(super) certificate_key: Option<PathBuf>,
    pub(super) crl: Option<PathBuf>,
    pub(super) ciphers: Option<crate::tls::CipherPolicy>,
    pub(super) session_reuse: Option<bool>,
    /// `grpc_ssl_*`, уже заданные на этом уровне (duplicate error).
    pub(super) ssl_seen: Vec<String>,
}

pub(super) struct ParsedGrpc {
    pub(super) target: PassTarget,
    pub(super) tls: bool,
    /// Хост из `grpc_pass` — значение `grpc_ssl_name` по умолчанию, как в nginx.
    pub(super) default_name: String,
}

pub(super) fn fresh_grpc() -> GrpcDraft {
    GrpcDraft {
        headers: Vec::new(),
        headers_local: false,
        hide: Vec::new(),
        hide_local: false,
        pass_headers: Vec::new(),
        pass_headers_local: false,
        ignore_headers: 0,
        ignore_headers_local: false,
        intercept_errors: None,
        intercept_errors_local: false,
        bind: None,
        bind_local: false,
        socket_keepalive: None,
        socket_keepalive_local: false,
        connect: None,
        read: None,
        send: None,
        next_error: true,
        next_timeout: true,
        next_non_idempotent: false,
        server_name: None,
        ssl_name: None,
        ssl_name_template: None,
        ssl_verify: None,
        protocols: None,
        protocols_local: false,
        trusted: None,
        certificate: None,
        certificate_key: None,
        crl: None,
        ciphers: None,
        session_reuse: None,
        ssl_seen: Vec::new(),
    }
}

pub(super) fn child_grpc(parent: &GrpcDraft) -> GrpcDraft {
    let mut draft = parent.clone();
    draft.headers_local = false;
    draft.hide_local = false;
    draft.pass_headers_local = false;
    draft.ignore_headers_local = false;
    draft.intercept_errors_local = false;
    draft.bind_local = false;
    draft.socket_keepalive_local = false;
    draft.ssl_seen.clear();
    draft.protocols_local = false;
    draft
}

pub(super) fn is_grpc_directive(name: &str) -> bool {
    matches!(
        name,
        "grpc_set_header"
            | "grpc_hide_header"
            | "grpc_connect_timeout"
            | "grpc_read_timeout"
            | "grpc_send_timeout"
            | "grpc_next_upstream"
            | "grpc_ssl_server_name"
            | "grpc_ssl_name"
            | "grpc_ssl_protocols"
            | "grpc_ssl_trusted_certificate"
            | "grpc_ssl_verify"
            | "grpc_bind"
            | "grpc_intercept_errors"
            | "grpc_ignore_headers"
            | "grpc_pass_header"
            | "grpc_ssl_certificate"
            | "grpc_ssl_certificate_key"
            | "grpc_ssl_ciphers"
            | "grpc_ssl_crl"
            | "grpc_ssl_password_file"
            | "grpc_ssl_session_reuse"
            | "grpc_ssl_verify_depth"
            | "grpc_socket_keepalive"
            | "grpc_allow_upstream"
            | "grpc_bind_dynamic"
            | "grpc_request_dynamic"
            | "grpc_ssl_key_log"
    )
}

pub(super) fn apply_grpc(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut GrpcDraft,
    base: &Path,
    known: &HashSet<String>,
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    match name {
        "grpc_set_header" => {
            if args.len() != 2 {
                return Err(placed.invalid("grpc_set_header: имя и значение"));
            }
            if !header_token(&args[0]) {
                return Err(placed.invalid("grpc_set_header: имя"));
            }
            let text = &args[1];
            if text
                .bytes()
                .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
            {
                return Err(placed.invalid("grpc_set_header: перевод строки в значении"));
            }
            let (value, template) = match header_val(name, text, placed) {
                Ok(value) => (value, None),
                Err(legacy) => {
                    // Переменные сверх legacy-набора — полноценный шаблон,
                    // как у proxy_set_header; раскрывается в http.rs после
                    // access-фазы (`auth_request_set` уже виден).
                    if !text.contains('$') {
                        return Err(legacy);
                    }
                    let template = vars::parse_template(text, false, known)
                        .map_err(|message| placed.invalid(format!("grpc_set_header: {message}")))?;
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
        "grpc_hide_header" => {
            let field = one_string(args, placed)?;
            if !header_token(&field) {
                return Err(placed.invalid("grpc_hide_header: имя"));
            }
            if !draft.hide_local {
                draft.hide.clear();
                draft.hide_local = true;
            }
            draft.hide.push(field.to_ascii_lowercase());
        }
        "grpc_pass_header" => {
            let field = one_string(args, placed)?;
            if !header_token(&field) {
                return Err(placed.invalid("grpc_pass_header: имя"));
            }
            if !draft.pass_headers_local {
                draft.pass_headers.clear();
                draft.pass_headers_local = true;
            }
            draft.pass_headers.push(field.to_ascii_lowercase());
        }
        "grpc_ignore_headers" => {
            if args.is_empty() {
                return Err(placed.invalid("grpc_ignore_headers: field ..."));
            }
            let mut mask = 0u32;
            for arg in args {
                // nginx grpc_ignore_headers использует тот же
                // ngx_http_upstream_ignore_headers_masks, что и proxy.
                let Some(bit) = crate::proxy::ignore_header_bit(arg) else {
                    return Err(placed.invalid(format!("grpc_ignore_headers: {arg}")));
                };
                mask |= bit;
            }
            if !draft.ignore_headers_local {
                draft.ignore_headers = 0;
                draft.ignore_headers_local = true;
            }
            draft.ignore_headers |= mask;
        }
        "grpc_intercept_errors" => {
            if draft.intercept_errors_local {
                return Err(placed.invalid("grpc_intercept_errors: директива уже задана"));
            }
            draft.intercept_errors = Some(on_off(args, placed, name)?);
            draft.intercept_errors_local = true;
        }
        "grpc_bind" => {
            if draft.bind_local {
                return Err(placed.invalid("grpc_bind: директива уже задана"));
            }
            if args.is_empty() {
                return Err(placed.invalid("grpc_bind: адрес или off"));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid("grpc_bind: off без параметров"));
                }
                draft.bind = Some(None);
            } else {
                if args.len() > 1 {
                    return Err(placed.invalid(format!(
                        "grpc_bind: параметр {} не поддерживается (transparent, notransparent, accept_filter, ipv6only, freebind не реализованы)",
                        args[1]
                    )));
                }
                draft.bind = Some(Some(parse_literal_bind("grpc_bind", &args[0], placed)?));
            }
            draft.bind_local = true;
        }
        "grpc_socket_keepalive" => {
            if draft.socket_keepalive_local {
                return Err(placed.invalid("grpc_socket_keepalive: директива уже задана"));
            }
            draft.socket_keepalive = Some(on_off(args, placed, name)?);
            draft.socket_keepalive_local = true;
        }
        "grpc_connect_timeout" => {
            draft.connect = Some(proxy_time(name, args, placed)?);
        }
        "grpc_read_timeout" => {
            draft.read = Some(proxy_time(name, args, placed)?);
        }
        "grpc_send_timeout" => {
            draft.send = Some(proxy_time(name, args, placed)?);
        }
        "grpc_next_upstream" => parse_grpc_next(args, placed, draft)?,
        "grpc_ssl_server_name" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            draft.server_name = Some(on_off(args, placed, name)?);
        }
        "grpc_ssl_name" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let value = one_string(args, placed)?;
            if value.contains('$') {
                let template = vars::parse_template(&value, false, known)
                    .map_err(|message| placed.invalid(format!("grpc_ssl_name: {message}")))?;
                draft.ssl_name = None;
                draft.ssl_name_template = Some(template);
            } else {
                if !crate::tls::valid_client_name(&value) {
                    return Err(placed
                        .invalid("grpc_ssl_name: только DNS-имя или IP без порта, схемы, пути"));
                }
                draft.ssl_name = Some(value);
                draft.ssl_name_template = None;
            }
        }
        "grpc_ssl_protocols" => {
            // ngx_conf_set_bitmask_slot: повторы на одном уровне OR-ятся,
            // первая локальная директива заменяет унаследованную маску.
            let (tls12, tls13) = parse_protocols(args, placed)?;
            if !draft.protocols_local {
                draft.protocols = Some((false, false));
                draft.protocols_local = true;
            }
            let current = draft.protocols.unwrap_or((false, false));
            draft.protocols = Some((current.0 || tls12, current.1 || tls13));
        }
        "grpc_ssl_trusted_certificate" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.trusted = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_verify" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let value = on_off(args, placed, name)?;
            draft.ssl_verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "grpc_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "grpc_ssl_certificate" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.certificate = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_certificate_key" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.certificate_key = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_crl" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            draft.crl = Some(config_file(base, &text, placed, name)?);
        }
        "grpc_ssl_ciphers" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            let policy = parse_tls12_ciphers("grpc_ssl_ciphers", args, placed)?;
            for skipped in &policy.skipped_dhe {
                limits.warnings.insert(format!(
                    "grpc_ssl_ciphers: {skipped} не поддерживается (DHE отсутствует в ring) и пропущен"
                ));
            }
            draft.ciphers = Some(policy);
        }
        "grpc_ssl_session_reuse" => {
            seen_once(&mut draft.ssl_seen, name, placed)?;
            draft.session_reuse = Some(on_off(args, placed, name)?);
        }
        "grpc_ssl_verify_depth" => {
            return Err(placed.invalid(
                "grpc_ssl_verify_depth: есть в nginx, у нас пока нет: rustls не настраивает глубину проверки цепочки",
            ));
        }
        "grpc_ssl_password_file" => {
            return Err(placed.invalid(
                "grpc_ssl_password_file: есть в nginx, у нас пока нет: зашифрованные ключи rustls/ring не читает",
            ));
        }
        "grpc_allow_upstream"
        | "grpc_bind_dynamic"
        | "grpc_request_dynamic"
        | "grpc_ssl_key_log" => {
            return Err(placed.invalid(format!("{name} есть в nginx, у нас пока нет")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

pub(super) fn parse_grpc_next(
    args: &[String],
    placed: &Placed,
    draft: &mut GrpcDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("grpc_next_upstream без аргументов"));
    }
    if args.iter().any(|arg| arg == "off") {
        if args.len() != 1 {
            return Err(placed.invalid("grpc_next_upstream: off отдельно"));
        }
        draft.next_error = false;
        draft.next_timeout = false;
        draft.next_non_idempotent = false;
        return Ok(());
    }
    draft.next_error = false;
    draft.next_timeout = false;
    draft.next_non_idempotent = false;
    for arg in args {
        match arg.as_str() {
            "error" => draft.next_error = true,
            "timeout" => draft.next_timeout = true,
            "non_idempotent" => draft.next_non_idempotent = true,
            _ => return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет"))),
        }
    }
    Ok(())
}

pub(super) fn parse_grpc_pass(args: &[String], placed: &Placed) -> Result<ParsedGrpc, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid("переменные в grpc_pass есть в nginx, у нас пока нет"));
    }
    let (tls, rest) = if let Some(rest) = raw.strip_prefix("grpcs://") {
        (true, rest)
    } else if let Some(rest) = raw.strip_prefix("grpc://") {
        (false, rest)
    } else {
        return Err(placed.invalid("grpc_pass: grpc://адрес"));
    };
    if rest.is_empty() || rest.contains(['/', '?', '@', ' ', '\\']) {
        return Err(placed.invalid("grpc_pass: адрес"));
    }
    let default_port = if tls { 443 } else { 80 };
    let default_name = if let Some(after) = rest.strip_prefix('[') {
        after.split(']').next().unwrap_or("").to_string()
    } else if rest.parse::<IpAddr>().is_ok() {
        rest.to_string()
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        if port.parse::<u16>().is_ok() {
            host.to_string()
        } else {
            rest.to_string()
        }
    } else {
        rest.to_string()
    };
    let target = if let Ok(addr) = socket_with_port(rest, default_port) {
        PassTarget::Addr(addr)
    } else if upstream_name(rest) {
        PassTarget::Name(rest.to_string())
    } else {
        return Err(placed.invalid("grpc_pass: адрес или upstream"));
    };
    Ok(ParsedGrpc {
        target,
        tls,
        default_name,
    })
}

pub(super) fn build_grpc(
    parsed: ParsedGrpc,
    draft: &GrpcDraft,
    upstreams: &BTreeMap<String, Arc<Group>>,
) -> Result<crate::grpc::Grpc, ConfigError> {
    let addrs = match parsed.target {
        PassTarget::Addr(addr) => vec![addr],
        PassTarget::Name(name) => {
            let group = upstreams
                .get(name.as_str())
                .cloned()
                .ok_or_else(|| ConfigError::Invalid(format!("нет upstream {name}")))?;
            group.live_addrs()
        }
        PassTarget::Host { .. } => {
            return Err(ConfigError::Invalid(
                "grpc_pass: имя хоста пока не поддерживается".into(),
            ));
        }
    };
    let (tls12, tls13) = draft.protocols.unwrap_or((true, true));
    let seconds = Duration::from_secs(60);
    if parsed.tls {
        if draft.certificate.is_some() != draft.certificate_key.is_some() {
            return Err(ConfigError::Invalid(
                "grpc_ssl_certificate и grpc_ssl_certificate_key задаются только вместе".into(),
            ));
        }
        let verify = draft.ssl_verify.unwrap_or(true);
        if !verify && draft.trusted.is_some() {
            return Err(ConfigError::Invalid(
                "grpc_ssl_trusted_certificate несовместим с grpc_ssl_verify off".into(),
            ));
        }
        if !verify && draft.crl.is_some() {
            return Err(ConfigError::Invalid(
                "grpc_ssl_crl несовместим с grpc_ssl_verify off".into(),
            ));
        }
    }
    // ngx_http_upstream_hide_headers_hash: дефолтный grpc-список плюс явные
    // grpc_hide_header, после чего grpc_pass_header убирает имя из итогового
    // хеша (в nginx pass сильнее hide, в том числе для явного hide).
    let mut hide: Vec<String> = crate::grpc::DEFAULT_HIDE_HEADERS
        .iter()
        .map(|field| (*field).to_string())
        .collect();
    for field in &draft.hide {
        if !hide.iter().any(|hidden| hidden.eq_ignore_ascii_case(field)) {
            hide.push(field.clone());
        }
    }
    if !draft.pass_headers.is_empty() {
        hide.retain(|field| {
            !draft
                .pass_headers
                .iter()
                .any(|passed| passed.eq_ignore_ascii_case(field))
        });
    }
    crate::grpc::open(crate::grpc::Spec {
        addrs,
        tls: parsed.tls,
        trusted: draft.trusted.clone(),
        tls12,
        tls13,
        server_name: draft.server_name.unwrap_or(false),
        name: draft.ssl_name.clone(),
        default_name: Some(parsed.default_name),
        name_template: draft.ssl_name_template.clone(),
        verify: draft.ssl_verify,
        client_cert: draft.certificate.clone(),
        client_key: draft.certificate_key.clone(),
        crl: draft.crl.clone(),
        ciphers: draft.ciphers.clone(),
        session_reuse: draft.session_reuse,
        headers: draft.headers.clone(),
        hide,
        ignore_headers: draft.ignore_headers,
        intercept_errors: draft.intercept_errors.unwrap_or(false),
        bind: draft.bind.flatten(),
        socket_keepalive: draft.socket_keepalive.unwrap_or(false),
        connect_timeout: draft.connect.unwrap_or(seconds),
        read_timeout: draft.read.unwrap_or(seconds),
        send_timeout: draft.send.unwrap_or(seconds),
        next_error: draft.next_error,
        next_timeout: draft.next_timeout,
        next_non_idempotent: draft.next_non_idempotent,
    })
    .map_err(ConfigError::Invalid)
}
