use super::*;

#[derive(Clone)]
pub(super) struct StreamDraft {
    pub(super) connect: Option<Duration>,
    pub(super) connect_here: bool,
    pub(super) session: Option<Duration>,
    pub(super) session_here: bool,
    pub(super) protocol: Option<Duration>,
    pub(super) protocol_here: bool,
    pub(super) next: Option<bool>,
    pub(super) next_here: bool,
    pub(super) preread: Option<bool>,
    pub(super) preread_here: bool,
    /// `proxy_bind`: `None` — не задана (наследуется), `Some(None)` —
    /// явный `off`, `Some(Some(bind))` — литерал или шаблон локального адреса.
    pub(super) bind: Option<Option<crate::proxy::ProxyBindSpec>>,
    pub(super) bind_here: bool,
    pub(super) bind_transparent: bool,
    /// `proxy_socket_keepalive` (по умолчанию off).
    pub(super) socket_keepalive: Option<bool>,
    pub(super) socket_keepalive_here: bool,
    /// `proxy_upload_rate` / `proxy_download_rate` (байт/с, 0 — без лимита).
    pub(super) upload_rate: Option<u64>,
    pub(super) upload_rate_here: bool,
    pub(super) download_rate: Option<u64>,
    pub(super) download_rate_here: bool,
    /// `proxy_half_close` (по умолчанию off).
    pub(super) half_close: Option<bool>,
    pub(super) half_close_here: bool,
    /// `proxy_requests`: `None` — директива не задана (на Virt это 0).
    pub(super) proxy_requests: Option<u32>,
    pub(super) proxy_requests_here: bool,
    /// `proxy_responses`: `None` — не задана и остаётся `None` на Virt.
    pub(super) proxy_responses: Option<u32>,
    pub(super) proxy_responses_here: bool,
    pub(super) access: AccessDraft,
    /// Серверные `ssl_*` для `listen ... ssl`; локальные значения server
    /// перекрывают унаследованные из stream по каждой директиве отдельно.
    pub(super) ssl: SslDraft,
    /// В этом server явно стояла хотя бы одна серверная ssl-директива.
    pub(super) ssl_explicit: bool,
    /// `ssl_alpn` (stream/server); None — ALPN не предлагается.
    pub(super) alpn: Option<Vec<Vec<u8>>>,
    pub(super) alpn_here: bool,
    pub(super) handshake_timeout: Option<Duration>,
    pub(super) handshake_timeout_here: bool,
    /// Клиентский TLS для `proxy_ssl on` (stream/server).
    pub(super) proxy_tls: StreamClientTlsDraft,
    /// `access_log` уровня stream/server: `None` — наследовать, `Some`
    /// замещает унаследованный набор целиком; пустой вектор — `off`.
    pub(super) access_logs: Option<Vec<Arc<AccessLogSink>>>,
    /// Были ли уже директивы `access_log` именно на этом уровне.
    pub(super) access_log_own: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct StreamClientTlsDraft {
    pub(super) on: Option<bool>,
    pub(super) certificate: Option<PathBuf>,
    pub(super) key: Option<PathBuf>,
    pub(super) crl: Option<PathBuf>,
    pub(super) name: Option<String>,
    pub(super) protocols: Option<(bool, bool)>,
    pub(super) server_name: Option<bool>,
    pub(super) session_reuse: Option<bool>,
    pub(super) trusted_ca: Option<PathBuf>,
    pub(super) verify: Option<bool>,
    pub(super) ciphers: Option<crate::tls::CipherPolicy>,
    pub(super) alpn: Option<Vec<Vec<u8>>>,
    /// `proxy_ssl_*`, уже заданные на этом уровне (duplicate error).
    pub(super) seen: Vec<String>,
}

pub(super) struct StreamListen {
    pub(super) bind: BindAddr,
    pub(super) proxy_protocol: bool,
    pub(super) default_server: bool,
    pub(super) ssl: bool,
}

pub(super) struct StreamBuilt {
    pub(super) listens: Vec<StreamListen>,
    pub(super) virt: Virt,
    pub(super) ssl: SslDraft,
    pub(super) alpn: Option<Vec<Vec<u8>>>,
}

/// Один server на адресе с `listen ... ssl`: кандидат в сертификаты
/// SNI-resolver'а и его TLS-политика.
pub(super) struct StreamTlsServer {
    pub(super) names: Vec<String>,
    pub(super) ssl: SslDraft,
    pub(super) alpn: Option<Vec<Vec<u8>>>,
}

pub(super) fn fresh_stream() -> StreamDraft {
    StreamDraft {
        connect: None,
        connect_here: false,
        session: None,
        session_here: false,
        protocol: None,
        protocol_here: false,
        next: None,
        next_here: false,
        preread: None,
        preread_here: false,
        bind: None,
        bind_here: false,
        bind_transparent: false,
        socket_keepalive: None,
        socket_keepalive_here: false,
        upload_rate: None,
        upload_rate_here: false,
        download_rate: None,
        download_rate_here: false,
        half_close: None,
        half_close_here: false,
        proxy_requests: None,
        proxy_requests_here: false,
        proxy_responses: None,
        proxy_responses_here: false,
        access: fresh_access(),
        ssl: SslDraft::default(),
        ssl_explicit: false,
        alpn: None,
        alpn_here: false,
        handshake_timeout: None,
        handshake_timeout_here: false,
        proxy_tls: StreamClientTlsDraft::default(),
        access_logs: None,
        access_log_own: false,
    }
}

pub(super) fn child_stream(parent: &StreamDraft) -> StreamDraft {
    let mut child = parent.clone();
    child.connect_here = false;
    child.session_here = false;
    child.protocol_here = false;
    child.next_here = false;
    child.preread_here = false;
    child.bind_here = false;
    child.socket_keepalive_here = false;
    child.upload_rate_here = false;
    child.download_rate_here = false;
    child.half_close_here = false;
    child.proxy_requests_here = false;
    child.proxy_responses_here = false;
    child.access = child_access(&parent.access);
    child.ssl = SslDraft::default();
    child.ssl_explicit = false;
    child.alpn_here = false;
    child.handshake_timeout_here = false;
    child.proxy_tls.seen.clear();
    child.access_log_own = false;
    child
}

pub(super) fn is_stream_directive(name: &str) -> bool {
    matches!(
        name,
        "stream"
            | "ssl_preread"
            | "proxy_timeout"
            | "proxy_protocol_timeout"
            | "ssl_handshake_timeout"
            | "ssl_alpn"
            | "proxy_ssl_alpn"
            | "proxy_bind"
            | "proxy_socket_keepalive"
            | "proxy_upload_rate"
            | "proxy_download_rate"
            | "proxy_half_close"
            | "proxy_requests"
            | "proxy_responses"
            | "geoip_country"
            | "geoip_city"
            | "geoip_org"
    ) || (is_ssl_directive(name) && name != "ssl_conf_command")
        || stream_unready(name)
}

/// Клиентские TLS-директивы stream-прокси. Часть из них сознательно
/// отвергается в `apply_stream_proxy_tls` (verify_depth, password_file, ...),
/// но должна попадать туда, а не в общий «неизвестно/не принимается».
pub(super) fn stream_proxy_tls_directive(name: &str) -> bool {
    matches!(
        name,
        "proxy_ssl"
            | "proxy_ssl_certificate"
            | "proxy_ssl_certificate_key"
            | "proxy_ssl_crl"
            | "proxy_ssl_name"
            | "proxy_ssl_protocols"
            | "proxy_ssl_server_name"
            | "proxy_ssl_session_reuse"
            | "proxy_ssl_trusted_certificate"
            | "proxy_ssl_verify"
            | "proxy_ssl_ciphers"
            | "proxy_ssl_alpn"
            | "proxy_ssl_verify_depth"
            | "proxy_ssl_password_file"
            | "proxy_ssl_conf_command"
            | "proxy_ssl_certificate_cache"
            | "proxy_ssl_key_log"
    )
}

pub(super) fn stream_unready(name: &str) -> bool {
    name == "ssl"
        || (name.starts_with("ssl_")
            && name != "ssl_preread"
            && name != "ssl_alpn"
            && name != "ssl_handshake_timeout"
            && !is_ssl_directive(name))
        || (name.starts_with("proxy_ssl_") && !stream_proxy_tls_directive(name))
        || matches!(
            name,
            "proxy_bind_dynamic"
                | "proxy_protocol"
                | "proxy_session_drop"
                | "resolver"
                | "resolver_timeout"
                | "geoip_proxy"
                | "geoip_proxy_recursive"
        )
}

pub(super) fn apply_stream(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    limits: &mut Limits,
    draft: &mut StreamDraft,
    known: &HashSet<String>,
) -> Result<(), ConfigError> {
    if stream_unready(name) {
        return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
    }
    if is_ssl_directive(name) {
        return apply_ssl(name, args, placed, base, &mut draft.ssl);
    }
    if stream_proxy_tls_directive(name) {
        return apply_stream_proxy_tls(name, args, placed, base, limits, draft);
    }
    match name {
        "ssl_preread" => set_once(
            &mut draft.preread,
            &mut draft.preread_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_connect_timeout" => set_once(
            &mut draft.connect,
            &mut draft.connect_here,
            stream_proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_timeout" => set_once(
            &mut draft.session,
            &mut draft.session_here,
            stream_proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_protocol_timeout" => set_once(
            &mut draft.protocol,
            &mut draft.protocol_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_next_upstream" => set_once(
            &mut draft.next,
            &mut draft.next_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "ssl_handshake_timeout" => set_once(
            &mut draft.handshake_timeout,
            &mut draft.handshake_timeout_here,
            stream_handshake_timeout(name, args, placed)?,
            placed,
            name,
        ),
        "ssl_alpn" => {
            if draft.alpn_here {
                return Err(placed.invalid("ssl_alpn повторяется"));
            }
            draft.alpn_here = true;
            draft.alpn = Some(parse_alpn(name, args, placed)?);
            Ok(())
        }
        "proxy_bind" => {
            if draft.bind_here {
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
                draft.bind = Some(Some(parse_proxy_bind(&args[0], placed, known, true)?));
                draft.bind_transparent = transparent;
            }
            draft.bind_here = true;
            Ok(())
        }
        "proxy_socket_keepalive" => set_once(
            &mut draft.socket_keepalive,
            &mut draft.socket_keepalive_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_upload_rate" => set_once(
            &mut draft.upload_rate,
            &mut draft.upload_rate_here,
            stream_rate(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_download_rate" => set_once(
            &mut draft.download_rate,
            &mut draft.download_rate_here,
            stream_rate(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_half_close" => set_once(
            &mut draft.half_close,
            &mut draft.half_close_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_requests" => set_once(
            &mut draft.proxy_requests,
            &mut draft.proxy_requests_here,
            one_u32(args, placed)?,
            placed,
            name,
        ),
        "proxy_responses" => set_once(
            &mut draft.proxy_responses,
            &mut draft.proxy_responses_here,
            one_u32(args, placed)?,
            placed,
            name,
        ),
        _ => Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
}

/// `proxy_connect_timeout` / `proxy_timeout` — msec-слоты nginx
/// (`ngx_conf_set_msec_slot`): принимают `0` (таймер выключен), миллисекунды
/// и обычные единицы `parse_time`. Верхний предел 365 дней — защита таймера
/// от переполнения, а не ограничение nginx.
pub(super) fn stream_proxy_time(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value > Duration::from_secs(365 * 24 * 3600) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

/// `proxy_upload_rate` / `proxy_download_rate` — статический размер
/// (`ngx_parse_size`): целые байты с суффиксами k/K, m/M, g/G; ноль
/// выключает лимит. Отрицательные значения, переменные и иные суффиксы
/// отвергаются.
pub(super) fn stream_rate(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<u64, ConfigError> {
    let text = one_string(args, placed)?;
    if text.contains('$') {
        return Err(placed.invalid(format!("{name}: переменные в rate не принимаются ({text})")));
    }
    parse_stream_rate(&text).ok_or_else(|| placed.invalid(format!("{name}: не размер ({text})")))
}

pub(super) fn parse_stream_rate(text: &str) -> Option<u64> {
    let (number, factor) = if let Some(number) = text.strip_suffix(['k', 'K']) {
        (number, 1024u64)
    } else if let Some(number) = text.strip_suffix(['m', 'M']) {
        (number, 1024 * 1024)
    } else if let Some(number) = text.strip_suffix(['g', 'G']) {
        (number, 1024 * 1024 * 1024)
    } else {
        (text, 1)
    };
    if number.is_empty() || !number.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    number.parse::<u64>().ok()?.checked_mul(factor)
}

pub(super) fn stream_handshake_timeout(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Duration, ConfigError> {
    let text = one_string(args, placed)?;
    let value =
        parse_time(&text).map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
    if value.is_zero() {
        return Err(placed.invalid(format!("{name}: время должно быть больше 0")));
    }
    if value > Duration::from_secs(365 * 24 * 3600) {
        return Err(placed.invalid(format!("{name}: время больше 365 дней")));
    }
    Ok(value)
}

pub(super) fn parse_alpn(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Vec<Vec<u8>>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен хотя бы один protocol")));
    }
    let mut out = Vec::new();
    for arg in args {
        if arg.is_empty()
            || arg.len() > 255
            || arg
                .bytes()
                .any(|byte| byte == 0 || byte == b'\r' || byte == b'\n')
        {
            return Err(placed.invalid(format!(
                "{name}: protocol должен быть 1..255 байт без управляющих символов"
            )));
        }
        out.push(arg.as_bytes().to_vec());
    }
    Ok(out)
}

pub(super) fn apply_stream_proxy_tls(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    limits: &mut Limits,
    draft: &mut StreamDraft,
) -> Result<(), ConfigError> {
    let tls = &mut draft.proxy_tls;
    match name {
        "proxy_ssl" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.on = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_certificate" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.certificate = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_certificate_key" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.key = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_crl" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.crl = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_name" => {
            seen_once(&mut tls.seen, name, placed)?;
            let value = one_string(args, placed)?;
            if !crate::tls::valid_client_name(&value) {
                return Err(placed.invalid(
                    "proxy_ssl_name: только литеральное DNS-имя или IP без порта, схемы, пути и $",
                ));
            }
            tls.name = Some(value);
        }
        "proxy_ssl_protocols" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.protocols = Some(parse_proxy_protocols(args, placed)?);
        }
        "proxy_ssl_server_name" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.server_name = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_session_reuse" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.session_reuse = Some(on_off(args, placed, name)?);
        }
        "proxy_ssl_trusted_certificate" => {
            seen_once(&mut tls.seen, name, placed)?;
            let text = one_string(args, placed)?;
            reject_var_path(&text, placed, name)?;
            tls.trusted_ca = Some(config_file(base, &text, placed, name)?);
        }
        "proxy_ssl_verify" => {
            seen_once(&mut tls.seen, name, placed)?;
            let value = on_off(args, placed, name)?;
            tls.verify = Some(value);
            if !value {
                limits.warnings.insert(
                    "proxy_ssl_verify off: проверка TLS-сертификата upstream отключена (небезопасно)"
                        .to_string(),
                );
            }
        }
        "proxy_ssl_ciphers" => {
            seen_once(&mut tls.seen, name, placed)?;
            let policy = parse_tls12_ciphers("proxy_ssl_ciphers", args, placed)?;
            for skipped in &policy.skipped_dhe {
                limits.warnings.insert(format!(
                    "proxy_ssl_ciphers: {skipped} не поддерживается (DHE отсутствует в ring) и пропущен"
                ));
            }
            tls.ciphers = Some(policy);
        }
        "proxy_ssl_alpn" => {
            seen_once(&mut tls.seen, name, placed)?;
            tls.alpn = Some(parse_alpn(name, args, placed)?);
        }
        "proxy_ssl_verify_depth"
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

pub(super) fn set_once<T>(
    slot: &mut Option<T>,
    here: &mut bool,
    value: T,
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    if *here {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    *here = true;
    *slot = Some(value);
    Ok(())
}

pub(super) fn apply_stream_geoip(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    catalog: &mut StreamVarsCatalog,
) -> Result<(), ConfigError> {
    match name {
        "geoip_country" => {
            let src = mmdb_path(base, args, placed, name, catalog.geoip.country_installed())?;
            catalog.geoip.install_country(&src.path).map_err(|_| {
                ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
            })?;
        }
        "geoip_city" => {
            let src = mmdb_path(base, args, placed, name, catalog.geoip.city_installed())?;
            catalog.geoip.install_city(&src.path).map_err(|_| {
                ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
            })?;
        }
        "geoip_org" => {
            let src = mmdb_path(base, args, placed, name, catalog.geoip.org_installed())?;
            catalog.geoip.install_org(&src.path).map_err(|_| {
                ConfigError::Invalid(format!("{}:{}: нужен файл mmdb", src.file, src.line))
            })?;
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

pub(super) fn stream_setting(name: &str) -> bool {
    matches!(
        name,
        "ssl_preread"
            | "proxy_connect_timeout"
            | "proxy_timeout"
            | "proxy_protocol_timeout"
            | "proxy_next_upstream"
            | "ssl_handshake_timeout"
            | "ssl_alpn"
            | "proxy_bind"
            | "proxy_socket_keepalive"
            | "proxy_upload_rate"
            | "proxy_download_rate"
            | "proxy_half_close"
            | "proxy_requests"
            | "proxy_responses"
    ) || is_ssl_directive(name)
        || stream_proxy_tls_directive(name)
}

pub(super) fn stream_access(name: &str) -> bool {
    matches!(name, "allow" | "deny" | "limit_conn" | "set_real_ip_from")
}

pub(super) fn unready_stmt(stmt: &Stmt) -> Option<ConfigError> {
    let name = match stmt {
        Stmt::Dir { name, .. } | Stmt::Block { name, .. } => name.as_str(),
    };
    if stream_unready(name) {
        Some(place_of(stmt).invalid(format!("{name}: есть в nginx, у нас пока нет")))
    } else {
        None
    }
}

pub(super) fn parse_stream(
    body: &[Stmt],
    base: &Path,
    limits: &mut Limits,
) -> Result<Runtime, ConfigError> {
    let mut draft = fresh_stream();
    let mut zones = Zones::default();
    let mut upstreams = BTreeMap::new();
    let mut upstream_zones = Vec::new();
    // Как и в HTTP: имена всех map/geo/split_clients/set известны заранее
    // (ленивое вычисление допускает ссылки на объявления ниже), а владение
    // именем проверяется при разборе каждого объявления.
    let mut known = HashSet::new();
    collect_var_names(body, &mut known);
    let mut owners: HashMap<String, &'static str> = HashMap::new();
    let mut catalog = StreamVarsCatalog::default();
    // `log_format` в nginx имеет контекст только stream (не server) и живёт
    // в собственном пространстве имён: HTTP-форматы (включая встроенный
    // combined) stream не видит и наоборот. Как и в HTTP-разборе проекта,
    // форматы собираются заранее, чтобы `access_log` мог ссылаться на
    // объявленный ниже формат.
    let mut formats: HashMap<String, Arc<LogFormat>> = HashMap::new();
    for stmt in body {
        if let Stmt::Dir { name, args, .. } = stmt {
            if name == "log_format" {
                let placed = place_of(stmt);
                let format = parse_log_format(args, &placed, &known, true)?;
                if formats.contains_key(&format.name) {
                    return Err(placed.invalid(format!("log_format {} повторяется", format.name)));
                }
                formats.insert(format.name.clone(), format);
            }
        }
    }
    for stmt in body {
        let placed = place_of(stmt);
        if let Some(err) = unready_stmt(stmt) {
            return Err(err);
        }
        match stmt {
            Stmt::Dir { name, .. } if name == "log_format" => {}
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_stream_access_log(args, &placed, &mut draft, limits, &formats, &known)?;
            }
            Stmt::Dir { name, args, .. } if name == "limit_conn_zone" => {
                // В stream переменных-http нет: ключ проверяется только по
                // встроенным переменным адреса.
                let (key, zone, size) = conn_zone(args, &placed, &HashSet::new())?;
                if zones.conn(&zone).is_some() {
                    return Err(placed.invalid(format!("zone {zone} повторяется")));
                }
                zones.insert_conn(zone, key, size);
            }
            Stmt::Dir { name, args, .. }
                if name == "geoip_country" || name == "geoip_city" || name == "geoip_org" =>
            {
                apply_stream_geoip(name, args, &placed, base, &mut catalog)?;
            }
            Stmt::Dir { name, args, .. } if stream_setting(name) => {
                apply_stream(name, args, &placed, base, limits, &mut draft, &known)?;
            }
            Stmt::Dir { name, args, .. } if stream_access(name) => {
                // В stream доступны только allow/deny/limit_conn/...;
                // auth_request_set здесь не бывает и known/owners не нужны.
                apply_access(
                    name,
                    args,
                    &placed,
                    base,
                    &mut draft.access,
                    &HashSet::new(),
                    &mut HashMap::new(),
                )?;
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "upstream" => {
                let (group_name, group, zone) =
                    parse_upstream(args, body, &placed, None, Duration::from_secs(30), false)?;
                if upstreams.insert(group_name.clone(), group).is_some() {
                    return Err(placed.invalid(format!("upstream {group_name} повторяется")));
                }
                if let Some(zone) = zone {
                    upstream_zones.push(zone);
                }
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "map" => {
                let map = parse_map(args, body, &placed, &known, VarScope::Stream)?;
                if vars::is_stream_builtin(&map.dest) {
                    return Err(placed.invalid(format!(
                        "map: встроенная переменная {} повторяется",
                        map.dest
                    )));
                }
                claim_var(&mut owners, &map.dest, "map", &placed)?;
                catalog.maps.push(map);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "geo" => {
                let geo = parse_geo(args, body, &placed, &known, VarScope::Stream)?;
                if vars::is_stream_builtin(&geo.dest) {
                    return Err(placed.invalid(format!(
                        "geo: встроенная переменная {} повторяется",
                        geo.dest
                    )));
                }
                claim_var(&mut owners, &geo.dest, "geo", &placed)?;
                catalog.geos.push(geo);
            }
            Stmt::Block {
                name, args, body, ..
            } if name == "split_clients" => {
                let split = parse_split(args, body, &placed, &known, VarScope::Stream)?;
                if vars::is_stream_builtin(&split.dest) {
                    return Err(placed.invalid(format!(
                        "split_clients: встроенная переменная {} повторяется",
                        split.dest
                    )));
                }
                claim_var(&mut owners, &split.dest, "split", &placed)?;
                catalog.splits.push(split);
            }
            Stmt::Block { name, .. } if name == "server" => {}
            other => return Err(reject(other)),
        }
    }
    finish_upstream_zones(&upstream_zones)?;
    let catalog = Arc::new(catalog);
    let mut specs = Vec::new();
    let mut tls_drafts: Vec<Vec<StreamTlsServer>> = Vec::new();
    for stmt in body {
        if let Stmt::Block {
            name, args, body, ..
        } = stmt
        {
            if name == "server" {
                let placed = place_of(stmt);
                if !args.is_empty() {
                    return Err(placed.invalid("у server нет аргументов"));
                }
                let built = parse_stream_server(
                    body,
                    &draft,
                    &zones,
                    &upstreams,
                    base,
                    limits,
                    &placed,
                    &known,
                    &mut owners,
                    &catalog,
                    &formats,
                )?;
                push_stream_server(&mut specs, &mut tls_drafts, built, &placed)?;
            }
        }
    }
    if specs.is_empty() {
        return Err(ConfigError::Invalid("нет listen".into()));
    }
    finish_stream_specs(&mut specs);
    build_stream_tls(&mut specs, &tls_drafts, limits)?;
    Ok(Runtime { specs })
}

#[allow(clippy::too_many_arguments)]
pub(super) fn parse_stream_server(
    body: &[Stmt],
    parent: &StreamDraft,
    zones: &Zones,
    upstreams: &BTreeMap<String, Arc<Group>>,
    base: &Path,
    limits: &mut Limits,
    server_at: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
    catalog: &Arc<StreamVarsCatalog>,
    formats: &HashMap<String, Arc<LogFormat>>,
) -> Result<StreamBuilt, ConfigError> {
    let mut draft = child_stream(parent);
    let mut listens = Vec::new();
    let mut names = Vec::new();
    let mut pass = None;
    let mut proxy_host: Option<String> = None;
    let mut reply: Option<crate::stream::ReturnText> = None;
    let mut sets: Vec<StreamSet> = Vec::new();
    for stmt in body {
        let placed = place_of(stmt);
        if let Some(err) = unready_stmt(stmt) {
            return Err(err);
        }
        match stmt {
            Stmt::Dir { name, args, .. } if name == "listen" => {
                listens.push(parse_stream_listen(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                names.extend(server_names(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "proxy_pass" => {
                if pass.is_some() {
                    return Err(placed.invalid("proxy_pass повторяется"));
                }
                let (value, host) = parse_stream_pass(args, &placed, upstreams, known)?;
                pass = Some(value);
                proxy_host = Some(host);
            }
            Stmt::Dir { name, args, .. } if name == "return" => {
                if reply.is_some() {
                    return Err(placed.invalid("return повторяется"));
                }
                let [value] = args.as_slice() else {
                    return Err(placed.invalid("return: нужен один аргумент"));
                };
                let text = vars::parse_stream_template(value, false, known)
                    .map_err(|err| placed.invalid(format!("return: {err}")))?;
                reply = Some(crate::stream::ReturnText::from_template(text));
            }
            Stmt::Dir { name, args, .. } if name == "set" => {
                sets.push(parse_stream_set(args, &placed, known, owners)?);
            }
            Stmt::Dir { name, args, .. } if name == "access_log" => {
                apply_stream_access_log(args, &placed, &mut draft, limits, formats, known)?;
            }
            Stmt::Dir { name, args, .. } if stream_setting(name) || stream_unready(name) => {
                apply_stream(name, args, &placed, base, limits, &mut draft, known)?;
                if is_ssl_directive(name) || name == "ssl_alpn" || name == "ssl_handshake_timeout" {
                    draft.ssl_explicit = true;
                }
            }
            Stmt::Dir { name, args, .. } if stream_access(name) => {
                apply_access(
                    name,
                    args,
                    &placed,
                    base,
                    &mut draft.access,
                    &HashSet::new(),
                    &mut HashMap::new(),
                )?;
            }
            other => return Err(reject(other)),
        }
    }
    if listens.is_empty() {
        return Err(server_at.invalid("нет listen"));
    }
    let (pass, reply) = match (pass, reply) {
        (Some(_), Some(_)) => {
            return Err(server_at.invalid("return и proxy_pass несовместимы"));
        }
        (None, None) => return Err(server_at.invalid("нет proxy_pass или return")),
        (Some(pass), None) => (Some(pass), None),
        (None, Some(reply)) => (None, Some(reply)),
    };
    draft.ssl = draft.ssl.over(&parent.ssl);
    let has_ssl = listens.iter().any(|listen| listen.ssl);
    check_stream_ssl(&draft.ssl, has_ssl, draft.ssl_explicit, server_at)?;
    if draft.proxy_tls.certificate.is_some() != draft.proxy_tls.key.is_some() {
        return Err(server_at
            .invalid("proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе"));
    }
    let proxy_tls = match (&pass, draft.proxy_tls.on.unwrap_or(false)) {
        (None, _) | (_, false) => None,
        (Some(Pass::Unix(_)), true) => {
            return Err(server_at.invalid("proxy_ssl не поддерживается с proxy_pass unix:"));
        }
        (Some(_), true) => {
            let tls = &draft.proxy_tls;
            let name = tls
                .name
                .clone()
                .unwrap_or_else(|| proxy_host.clone().unwrap_or_default());
            let (tls12, tls13) = tls.protocols.unwrap_or((true, true));
            let profile = crate::tls::build_client_profile(crate::tls::ClientTlsRequest {
                name,
                server_name: tls.server_name.unwrap_or(false),
                verify: tls.verify.unwrap_or(true),
                trusted: tls.trusted_ca.clone(),
                tls12,
                tls13,
                client_cert: tls.certificate.clone(),
                client_key: tls.key.clone(),
                session_reuse: tls.session_reuse.unwrap_or(true),
                ciphers: tls.ciphers.clone(),
                crl: tls.crl.clone(),
                http2: false,
                // В stream без явного `proxy_ssl_alpn` ALPN не предлагается
                // (в отличие от HTTP-прокси, где default — http/1.1).
                alpn: Some(tls.alpn.clone().unwrap_or_default()),
                owner: crate::tls::TlsClientOwner::Stream,
            })
            .map_err(|message| server_at.invalid(message))?;
            Some(Arc::new(profile))
        }
    };
    let virt = Virt {
        names,
        preread: draft.preread.unwrap_or(false),
        pass,
        reply,
        connect_timeout: draft.connect.unwrap_or_else(|| Duration::from_secs(60)),
        session_timeout: draft.session.unwrap_or_else(|| Duration::from_secs(600)),
        protocol_timeout: draft.protocol.unwrap_or_else(|| Duration::from_secs(30)),
        next_upstream: draft.next.unwrap_or(true),
        bind: draft.bind.clone().flatten(),
        bind_transparent: draft.bind.as_ref().and_then(|item| item.as_ref()).is_some()
            && draft.bind_transparent,
        socket_keepalive: draft.socket_keepalive.unwrap_or(false),
        upload_rate: draft.upload_rate.unwrap_or(0),
        download_rate: draft.download_rate.unwrap_or(0),
        half_close: draft.half_close.unwrap_or(false),
        proxy_requests: draft.proxy_requests.unwrap_or(0),
        proxy_responses: draft.proxy_responses,
        access: stream_gate(&draft.access, zones, server_at)?,
        proxy_tls,
        handshake_timeout: draft
            .handshake_timeout
            .unwrap_or_else(|| Duration::from_secs(60)),
        sets,
        var_catalog: Arc::clone(catalog),
        access_logs: draft.access_logs.clone().unwrap_or_default(),
    };
    Ok(StreamBuilt {
        listens,
        virt,
        ssl: draft.ssl,
        alpn: draft.alpn,
    })
}

pub(super) fn check_stream_ssl(
    ssl: &SslDraft,
    has_ssl: bool,
    explicit: bool,
    server_at: &Placed,
) -> Result<(), ConfigError> {
    if !has_ssl {
        if explicit {
            return Err(server_at.invalid("ssl-директива без listen ssl"));
        }
        return Ok(());
    }
    if ssl.certificate.is_none() || ssl.key.is_none() {
        return Err(server_at.invalid("ssl: нужны ssl_certificate и ssl_certificate_key"));
    }
    validate_ssl_policy(ssl).map_err(|err| server_at.invalid(err.to_string()))?;
    Ok(())
}

pub(super) fn parse_stream_listen(
    args: &[String],
    placed: &Placed,
) -> Result<StreamListen, ConfigError> {
    let Some(spec) = args.first() else {
        return Err(placed.invalid("listen без адреса"));
    };
    let mut udp = false;
    let mut proxy_protocol = false;
    let mut default_server = false;
    let mut ssl = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "udp" => udp = true,
            "proxy_protocol" => proxy_protocol = true,
            "default_server" => default_server = true,
            "ssl" => ssl = true,
            other => return Err(placed.invalid(format!("listen: параметр {other} не принимается"))),
        }
    }
    if udp && proxy_protocol {
        return Err(placed.invalid("proxy_protocol: есть в nginx, у нас пока нет"));
    }
    if udp && ssl {
        return Err(placed.invalid("listen: ssl несовместим с udp"));
    }
    if ssl && proxy_protocol {
        return Err(placed.invalid("listen: ssl несовместим с proxy_protocol"));
    }
    let bind = if let Some(path) = spec.strip_prefix("unix:") {
        if udp {
            return Err(placed.invalid("listen: параметр udp не принимается"));
        }
        if ssl {
            return Err(placed.invalid("listen: ssl поддерживается только для TCP"));
        }
        BindAddr::Unix(stream_unix_path(path, placed)?)
    } else {
        BindAddr::Inet {
            addr: parse_socket(spec).map_err(|err| placed.wrap(err))?,
            udp,
        }
    };
    Ok(StreamListen {
        bind,
        proxy_protocol,
        default_server,
        ssl,
    })
}

pub(super) fn parse_stream_pass(
    args: &[String],
    placed: &Placed,
    upstreams: &BTreeMap<String, Arc<Group>>,
    known: &HashSet<String>,
) -> Result<(Pass, String), ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        let template = vars::parse_stream_template(&raw, false, known)
            .map_err(|err| placed.invalid(format!("proxy_pass: {err}")))?;
        // Имя для TLS-профиля у динамического адреса на этапе конфигурации
        // неизвестно: без явного proxy_ssl_name он не строится.
        return Ok((Pass::Dynamic(template), String::new()));
    }
    if let Some(path) = raw.strip_prefix("unix:") {
        return Ok((Pass::Unix(stream_unix_path(path, placed)?), String::new()));
    }
    if let Some(addr) = stream_socket(&raw) {
        // nginx `$proxy_host` для литерального адреса — его хост, а не
        // выбранный SocketAddr (важно для IPv6 и `localhost`).
        let host = if raw.parse::<SocketAddr>().is_ok() {
            addr.ip().to_string()
        } else {
            "localhost".to_string()
        };
        return Ok((Pass::Direct(addr), host));
    }
    if upstream_name(&raw) {
        let group = upstreams
            .get(&raw)
            .cloned()
            .ok_or_else(|| placed.invalid(format!("нет upstream {raw}")))?;
        return Ok((Pass::Group(group), raw));
    }
    Err(placed.invalid("proxy_pass: адрес или upstream"))
}

pub(super) fn parse_stream_set(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<StreamSet, ConfigError> {
    let [raw_name, value] = args else {
        return Err(placed.invalid("set: имя и значение"));
    };
    let Some(name) = vars::def_name(raw_name) else {
        return Err(placed.invalid("set: имя"));
    };
    if vars::is_stream_builtin(&name) {
        return Err(placed.invalid(format!("set: встроенная переменная {name} повторяется")));
    }
    claim_var(owners, &name, "set", placed)?;
    let value = vars::parse_stream_template(value, false, known)
        .map_err(|err| placed.invalid(format!("set: {err}")))?;
    Ok(StreamSet { name, value })
}

pub(super) fn stream_unix_path(path: &str, placed: &Placed) -> Result<PathBuf, ConfigError> {
    if path.is_empty() || path.bytes().any(|byte| byte == 0) {
        return Err(placed.invalid("unix: путь"));
    }
    Ok(PathBuf::from(path))
}

pub(super) fn stream_socket(text: &str) -> Option<SocketAddr> {
    if let Ok(addr) = text.parse::<SocketAddr>() {
        return Some(addr);
    }
    let (host, port) = text.rsplit_once(':')?;
    if !host.eq_ignore_ascii_case("localhost") {
        return None;
    }
    let port = port.parse().ok()?;
    Some(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
}

pub(super) fn stream_gate(
    draft: &AccessDraft,
    zones: &Zones,
    placed: &Placed,
) -> Result<Access, ConfigError> {
    let mut conn = Vec::new();
    for item in &draft.conn {
        let zone = zones
            .conn(&item.name)
            .ok_or_else(|| placed.invalid(format!("нет zone {}", item.name)))?;
        conn.push(ConnLimit {
            zone,
            limit: item.limit,
        });
    }
    Ok(Access {
        rules: draft.rules.clone(),
        real_ip: RealIp {
            from: draft.trusted.clone(),
            header: RealHeader::XRealIp,
            recursive: false,
        },
        conn,
        ..Access::default()
    })
}

pub(super) fn push_stream_server(
    specs: &mut Vec<Spec>,
    tls_drafts: &mut Vec<Vec<StreamTlsServer>>,
    built: StreamBuilt,
    placed: &Placed,
) -> Result<(), ConfigError> {
    let StreamBuilt {
        listens,
        virt,
        ssl,
        alpn,
    } = built;
    let mut seen = Vec::new();
    for listen in listens {
        let StreamListen {
            bind,
            proxy_protocol,
            default_server,
            ssl: listen_ssl,
        } = listen;
        if seen.iter().any(|item| item == &bind) {
            return Err(placed.invalid("listen повторяется"));
        }
        seen.push(bind.clone());
        if listen_ssl && virt.preread {
            return Err(placed.invalid("listen ssl несовместим с ssl_preread"));
        }
        if matches!(bind, BindAddr::Inet { udp: true, .. }) && virt.proxy_tls.is_some() {
            return Err(placed.invalid("proxy_ssl несовместим с listen udp"));
        }
        if let Some(index) = specs.iter().position(|spec| spec.bind == bind) {
            let existing_ssl = !tls_drafts[index].is_empty();
            if existing_ssl != listen_ssl {
                return Err(placed.invalid("listen ssl различается на одном адресе"));
            }
            let spec = &mut specs[index];
            if spec.proxy_protocol != proxy_protocol {
                return Err(placed.invalid("listen proxy_protocol не совпадает"));
            }
            if listen_ssl && spec.handshake_timeout != virt.handshake_timeout {
                return Err(placed.invalid("ssl_handshake_timeout различается на одном адресе"));
            }
            if default_server && spec.seats.iter().any(|seat| seat.default) {
                return Err(placed.invalid("default_server повторяется"));
            }
            spec.seats.push(Seat {
                virt: virt.clone(),
                default: default_server,
            });
            if listen_ssl {
                tls_drafts[index].push(StreamTlsServer {
                    names: virt.names.clone(),
                    ssl: ssl.clone(),
                    alpn: alpn.clone(),
                });
            }
        } else {
            specs.push(Spec {
                bind,
                proxy_protocol,
                preread: false,
                seats: vec![Seat {
                    virt: virt.clone(),
                    default: default_server,
                }],
                tls: None,
                handshake_timeout: virt.handshake_timeout,
            });
            tls_drafts.push(if listen_ssl {
                vec![StreamTlsServer {
                    names: virt.names.clone(),
                    ssl: ssl.clone(),
                    alpn: alpn.clone(),
                }]
            } else {
                Vec::new()
            });
        }
    }
    Ok(())
}

pub(super) fn finish_stream_specs(specs: &mut [Spec]) {
    for spec in specs {
        if !spec.seats.iter().any(|seat| seat.default) {
            if let Some(seat) = spec.seats.first_mut() {
                seat.default = true;
            }
        }
        spec.preread = spec.seats.iter().any(|seat| seat.virt.preread);
    }
}

/// Собрать один `TlsSetup` на адрес `listen ... ssl`: SNI-resolver получает
/// сертификаты всех server'ов этого адреса, а общая TLS-политика должна
/// совпадать (как в HTTP). Fallback-сертификат — у `default_server`.
pub(super) fn build_stream_tls(
    specs: &mut [Spec],
    drafts: &[Vec<StreamTlsServer>],
    limits: &mut Limits,
) -> Result<(), ConfigError> {
    check_ocsp_cache_zone_sizes(drafts.iter().flatten().map(|server| &server.ssl.ocsp_cache))?;
    for (index, spec) in specs.iter_mut().enumerate() {
        let servers = &drafts[index];
        if servers.is_empty() {
            continue;
        }
        let protocols = same_value(
            servers.iter().map(|server| server.ssl.protocols),
            "ssl_protocols различается на одном адресе",
        )?;
        let verify_client = same_value(
            servers.iter().map(|server| server.ssl.verify_client),
            "ssl_verify_client различается на одном адресе",
        )?;
        let client_ca = same_value(
            servers.iter().map(|server| server.ssl.client_ca.clone()),
            "ssl_client_certificate различается на одном адресе",
        )?;
        let trusted_ca = same_value(
            servers.iter().map(|server| server.ssl.trusted_ca.clone()),
            "ssl_trusted_certificate различается на одном адресе",
        )?;
        let crl = same_value(
            servers.iter().map(|server| server.ssl.crl.clone()),
            "ssl_crl различается на одном адресе",
        )?;
        let ocsp = same_value(
            servers.iter().map(|server| server.ssl.ocsp),
            "ssl_ocsp различается на одном адресе",
        )?;
        let ocsp_responder = same_value(
            servers
                .iter()
                .map(|server| server.ssl.ocsp_responder.clone()),
            "ssl_ocsp_responder различается на одном адресе",
        )?;
        let ocsp_cache = same_value(
            servers.iter().map(|server| server.ssl.ocsp_cache.clone()),
            "ssl_ocsp_cache различается на одном адресе",
        )?;
        let ciphers = same_value(
            servers.iter().map(|server| server.ssl.ciphers.clone()),
            "ssl_ciphers различается на одном адресе",
        )?;
        let prefer_server_ciphers = same_value(
            servers
                .iter()
                .map(|server| server.ssl.prefer_server_ciphers),
            "ssl_prefer_server_ciphers различается на одном адресе",
        )?;
        let curves = same_value(
            servers.iter().map(|server| server.ssl.curves.clone()),
            "ssl_ecdh_curve различается на одном адресе",
        )?;
        let session_cache = same_value(
            servers
                .iter()
                .map(|server| server.ssl.sessions.cache.clone()),
            "ssl_session_cache различается на одном адресе",
        )?;
        let session_timeout = same_value(
            servers.iter().map(|server| server.ssl.sessions.timeout),
            "ssl_session_timeout различается на одном адресе",
        )?;
        let session_tickets = same_value(
            servers.iter().map(|server| server.ssl.sessions.tickets),
            "ssl_session_tickets различается на одном адресе",
        )?;
        let alpn = same_value(
            servers.iter().map(|server| server.alpn.clone()),
            "ssl_alpn различается на одном адресе",
        )?;
        let mut identities = Vec::with_capacity(servers.len());
        let mut staple_refresh = Vec::new();
        for (seat_index, server) in servers.iter().enumerate() {
            let cert = server
                .ssl
                .certificate
                .clone()
                .ok_or_else(|| ConfigError::Invalid("ssl: нет ssl_certificate".into()))?;
            let key = server
                .ssl
                .key
                .clone()
                .ok_or_else(|| ConfigError::Invalid("ssl: нет ssl_certificate_key".into()))?;
            let default = spec.seats.get(seat_index).is_some_and(|seat| seat.default);
            identities.push(crate::tls::Identity {
                names: server.names.clone(),
                default,
                cert: cert.clone(),
                key,
                stapling: http_stapling(&server.ssl, &cert),
            });
            if let Some(target) = network_staple_refresh(&server.ssl, &cert, &server.names, default)
            {
                staple_refresh.push(target);
            }
        }
        let (tls12, tls13) = protocols.unwrap_or((true, true));
        let setup = crate::tls::build(crate::tls::TlsRequest {
            identities,
            tls12,
            tls13,
            client_ca,
            trusted_ca,
            verify_client: verify_client.unwrap_or(crate::tls::ClientVerify::Off),
            ocsp: ocsp.unwrap_or(crate::tls::ClientOcsp::Off),
            ocsp_responder,
            ocsp_cache: ocsp_cache.unwrap_or(crate::tls::OcspCache::Off),
            crl,
            http2: false,
            alpn: Some(alpn.unwrap_or_default()),
            acme_tls_alpn: false,
            staple_refresh,
            ciphers,
            prefer_server_ciphers: prefer_server_ciphers.unwrap_or(false),
            curves: curves.unwrap_or_default(),
            sessions: crate::tls::SessionSettings {
                cache: session_cache,
                timeout: session_timeout,
                tickets: session_tickets,
            },
        })
        .map_err(ConfigError::Invalid)?;
        for warning in &setup.warnings {
            limits.warnings.insert(warning.clone());
        }
        spec.tls = Some(setup);
    }
    Ok(())
}
