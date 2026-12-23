use super::*;

#[derive(Clone)]
pub(super) struct MailAuth {
    /// Authority for the `Host:` header, exactly as written in the URL.
    pub(super) host: String,
    pub(super) port: u16,
    /// Hostname when the authority is not an IP literal (or `localhost`).
    pub(super) name: Option<String>,
    /// Numeric target, or the legacy loopback alias `localhost`.
    pub(super) ip: Option<IpAddr>,
    pub(super) path: String,
}

#[derive(Clone)]
pub(super) struct MailDraft {
    pub(super) auth: Option<MailAuth>,
    pub(super) auth_here: bool,
    pub(super) auth_headers: Vec<AuthHttpHeader>,
    pub(super) auth_headers_here: bool,
    pub(super) auth_pass_client_cert: Option<bool>,
    pub(super) auth_pass_client_cert_here: bool,
    pub(super) auth_timeout: Option<Duration>,
    pub(super) auth_timeout_here: bool,
    pub(super) command_timeout: Option<Duration>,
    pub(super) command_timeout_here: bool,
    pub(super) proxy_timeout: Option<Duration>,
    pub(super) proxy_timeout_here: bool,
    pub(super) smtp_greeting_delay: Option<Duration>,
    pub(super) smtp_greeting_delay_here: bool,
    pub(super) proxy_protocol: Option<bool>,
    pub(super) proxy_protocol_here: bool,
    /// `xclient on|off` (mail proxy, SMTP): default on.
    pub(super) xclient: Option<bool>,
    pub(super) xclient_here: bool,
    /// `proxy_smtp_auth on|off` (mail proxy, SMTP): default off.
    pub(super) proxy_smtp_auth: Option<bool>,
    pub(super) proxy_smtp_auth_here: bool,
    /// `proxy_pass_error_message on|off` (mail proxy): передавать клиенту
    /// ответ backend, не совпавший с ожидаемым. Default off.
    pub(super) proxy_pass_error_message: Option<bool>,
    pub(super) proxy_pass_error_message_here: bool,
    pub(super) max_errors: Option<u32>,
    pub(super) max_errors_here: bool,
    pub(super) starttls: Option<StartTls>,
    pub(super) starttls_here: bool,
    pub(super) ssl: SslDraft,
    /// Клиентский TLS к почтовому backend (`proxy_ssl on`).
    pub(super) proxy_tls: MailClientTlsDraft,
    pub(super) server_name: Option<String>,
    pub(super) server_name_here: bool,
    pub(super) smtp_capabilities: Option<Vec<String>>,
    pub(super) smtp_capabilities_here: bool,
    pub(super) smtp_auth: Option<u8>,
    pub(super) smtp_auth_here: bool,
    pub(super) pop3_auth: Option<u8>,
    pub(super) pop3_auth_here: bool,
    pub(super) imap_auth: Option<u8>,
    pub(super) imap_auth_here: bool,
    pub(super) pop3_capabilities: Option<Vec<String>>,
    pub(super) pop3_capabilities_here: bool,
    pub(super) imap_capabilities: Option<Vec<String>>,
    pub(super) imap_capabilities_here: bool,
    /// Effective mail/server `resolver` settings and the committed async
    /// resolver instance. As in the http contexts, a local `resolver` or
    /// `resolver_timeout` rebuilds the instance; otherwise the parent's
    /// instance (and its cache) is inherited.
    pub(super) resolver_spec: Option<ResolverSpec>,
    pub(super) resolver_timeout: Duration,
    pub(super) resolver_here: bool,
    pub(super) resolver_timeout_here: bool,
    pub(super) resolver: Option<Arc<crate::dns::Resolver>>,
    /// `set_real_ip_from` в mail/server: сети доверенных socket peer'ов для
    /// effective адреса из входного PROXY protocol.
    pub(super) real_ip_from: Vec<crate::access::Net>,
    pub(super) real_ip_from_here: bool,
}

#[derive(Clone, Debug, Default)]
pub(super) struct MailClientTlsDraft {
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
    /// `proxy_ssl_*`, уже заданные на этом уровне (duplicate error).
    pub(super) seen: Vec<String>,
}

pub(super) struct MailBuilt {
    /// `listen` адрес, неявный TLS и обязательный входной PROXY protocol.
    pub(super) listens: Vec<(MailListen, bool, bool)>,
    pub(super) session: Arc<Session>,
}

pub(super) fn fresh_mail() -> MailDraft {
    MailDraft {
        auth: None,
        auth_here: false,
        auth_headers: Vec::new(),
        auth_headers_here: false,
        auth_pass_client_cert: None,
        auth_pass_client_cert_here: false,
        auth_timeout: None,
        auth_timeout_here: false,
        command_timeout: None,
        command_timeout_here: false,
        proxy_timeout: None,
        proxy_timeout_here: false,
        smtp_greeting_delay: None,
        smtp_greeting_delay_here: false,
        proxy_protocol: None,
        proxy_protocol_here: false,
        xclient: None,
        xclient_here: false,
        proxy_smtp_auth: None,
        proxy_smtp_auth_here: false,
        proxy_pass_error_message: None,
        proxy_pass_error_message_here: false,
        max_errors: None,
        max_errors_here: false,
        starttls: None,
        starttls_here: false,
        ssl: SslDraft::default(),
        proxy_tls: MailClientTlsDraft::default(),
        server_name: None,
        server_name_here: false,
        smtp_capabilities: None,
        smtp_capabilities_here: false,
        smtp_auth: None,
        smtp_auth_here: false,
        pop3_auth: None,
        pop3_auth_here: false,
        imap_auth: None,
        imap_auth_here: false,
        pop3_capabilities: None,
        pop3_capabilities_here: false,
        imap_capabilities: None,
        imap_capabilities_here: false,
        resolver_spec: None,
        resolver_timeout: Duration::from_secs(30),
        resolver_here: false,
        resolver_timeout_here: false,
        resolver: None,
        real_ip_from: Vec::new(),
        real_ip_from_here: false,
    }
}

pub(super) fn child_mail(parent: &MailDraft) -> MailDraft {
    let mut child = parent.clone();
    child.auth_here = false;
    child.auth_headers_here = false;
    child.auth_pass_client_cert_here = false;
    child.auth_timeout_here = false;
    child.command_timeout_here = false;
    child.proxy_timeout_here = false;
    child.smtp_greeting_delay_here = false;
    child.proxy_protocol_here = false;
    child.xclient_here = false;
    child.proxy_smtp_auth_here = false;
    child.proxy_pass_error_message_here = false;
    child.max_errors_here = false;
    child.starttls_here = false;
    child.server_name_here = false;
    child.smtp_capabilities_here = false;
    child.smtp_auth_here = false;
    child.pop3_auth_here = false;
    child.imap_auth_here = false;
    child.pop3_capabilities_here = false;
    child.imap_capabilities_here = false;
    child.resolver_here = false;
    child.resolver_timeout_here = false;
    child.real_ip_from_here = false;
    child.proxy_tls.seen.clear();
    child
}

impl MailDraft {
    /// Build the async resolver for this context when `resolver` or
    /// `resolver_timeout` was set here. Without a local override the inherited
    /// instance (and its shared cache) is kept.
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

pub(super) fn is_mail_directive(name: &str) -> bool {
    matches!(
        name,
        "mail"
            | "protocol"
            | "server_name"
            | "auth_http"
            | "auth_http_timeout"
            | "timeout"
            | "max_errors"
            | "starttls"
    ) || is_mail_ssl_directive(name)
        || mail_proxy_tls_directive(name)
}

/// Клиентские TLS-директивы mail-прокси (`mail`, `server`). Неподдерживаемые
/// по смыслу директивы из этого списка отвергаются явно в
/// `apply_mail_proxy_tls`, а не считаются неизвестными.
pub(super) fn mail_proxy_tls_directive(name: &str) -> bool {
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
            | "proxy_ssl_verify_depth"
            | "proxy_ssl_password_file"
            | "proxy_ssl_conf_command"
            | "proxy_ssl_certificate_cache"
            | "proxy_ssl_key_log"
            | "proxy_ssl_alpn"
    )
}

pub(super) fn is_mail_ssl_directive(name: &str) -> bool {
    matches!(
        name,
        "ssl_certificate"
            | "ssl_certificate_key"
            | "ssl_protocols"
            | "ssl_ciphers"
            | "ssl_prefer_server_ciphers"
            | "ssl_ecdh_curve"
            | "ssl_session_cache"
            | "ssl_session_timeout"
            | "ssl_session_tickets"
            | "ssl_session_ticket_key"
            | "ssl_verify_client"
            | "ssl_client_certificate"
            | "ssl_trusted_certificate"
            | "ssl_crl"
            | "ssl_dhparam"
            | "ssl_verify_depth"
            | "ssl_password_file"
            | "ssl_conf_command"
            | "ssl_certificate_compression"
    )
}

pub(super) fn apply_mail_ssl(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    draft: &mut SslDraft,
) -> Result<(), ConfigError> {
    if name == "ssl_certificate_compression" {
        return Err(placed.invalid("ssl_certificate_compression: есть в nginx, у нас пока нет"));
    }
    apply_ssl(name, args, placed, base, draft)
}

/// Разбор `proxy_ssl_*` в mail/server. Набор и семантика совпадают со
/// stream-версией: verify по умолчанию on (безопасный default nginr), SNI по
/// умолчанию off, resumption по умолчанию on, ciphers — только точный
/// TLS1.2-allowlist. ALPN почтовым протоколам не нужен и не поддерживается.
pub(super) fn apply_mail_proxy_tls(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    limits: &mut Limits,
    draft: &mut MailDraft,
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
        "proxy_ssl_verify_depth"
        | "proxy_ssl_password_file"
        | "proxy_ssl_conf_command"
        | "proxy_ssl_certificate_cache"
        | "proxy_ssl_key_log"
        | "proxy_ssl_alpn" => {
            return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

pub(super) fn mail_setting(name: &str) -> bool {
    matches!(
        name,
        "auth_http"
            | "auth_http_header"
            | "auth_http_pass_client_cert"
            | "auth_http_timeout"
            | "timeout"
            | "proxy_timeout"
            | "smtp_greeting_delay"
            | "proxy_protocol"
            | "xclient"
            | "proxy_smtp_auth"
            | "proxy_pass_error_message"
            | "smtp_auth"
            | "pop3_auth"
            | "imap_auth"
            | "max_errors"
            | "starttls"
            | "smtp_capabilities"
            | "pop3_capabilities"
            | "imap_capabilities"
            | "resolver"
            | "resolver_timeout"
            | "set_real_ip_from"
    )
}

pub(super) fn apply_mail(
    name: &str,
    args: &[String],
    placed: &Placed,
    _base: &Path,
    draft: &mut MailDraft,
) -> Result<(), ConfigError> {
    match name {
        "auth_http" => set_once(
            &mut draft.auth,
            &mut draft.auth_here,
            parse_auth_http(args, placed)?,
            placed,
            name,
        ),
        "auth_http_header" => apply_mail_auth_header(
            &mut draft.auth_headers,
            &mut draft.auth_headers_here,
            args,
            placed,
        ),
        "auth_http_pass_client_cert" => set_once(
            &mut draft.auth_pass_client_cert,
            &mut draft.auth_pass_client_cert_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "auth_http_timeout" => set_once(
            &mut draft.auth_timeout,
            &mut draft.auth_timeout_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "timeout" => set_once(
            &mut draft.command_timeout,
            &mut draft.command_timeout_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_timeout" => set_once(
            &mut draft.proxy_timeout,
            &mut draft.proxy_timeout_here,
            proxy_time(name, args, placed)?,
            placed,
            name,
        ),
        "smtp_greeting_delay" => set_once(
            &mut draft.smtp_greeting_delay,
            &mut draft.smtp_greeting_delay_here,
            cache_lock_time(name, args, placed)?,
            placed,
            name,
        ),
        "proxy_protocol" => set_once(
            &mut draft.proxy_protocol,
            &mut draft.proxy_protocol_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "xclient" => set_once(
            &mut draft.xclient,
            &mut draft.xclient_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_smtp_auth" => set_once(
            &mut draft.proxy_smtp_auth,
            &mut draft.proxy_smtp_auth_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "proxy_pass_error_message" => set_once(
            &mut draft.proxy_pass_error_message,
            &mut draft.proxy_pass_error_message_here,
            on_off(args, placed, name)?,
            placed,
            name,
        ),
        "max_errors" => {
            let value = one_u32(args, placed)?;
            if value == 0 {
                return Err(placed.invalid("max_errors вне диапазона"));
            }
            set_once(
                &mut draft.max_errors,
                &mut draft.max_errors_here,
                value,
                placed,
                name,
            )
        }
        "starttls" => set_once(
            &mut draft.starttls,
            &mut draft.starttls_here,
            parse_starttls(args, placed)?,
            placed,
            name,
        ),
        "smtp_capabilities" => apply_mail_capabilities(
            &mut draft.smtp_capabilities,
            &mut draft.smtp_capabilities_here,
            args,
            placed,
            name,
        ),
        "pop3_capabilities" => apply_mail_capabilities(
            &mut draft.pop3_capabilities,
            &mut draft.pop3_capabilities_here,
            args,
            placed,
            name,
        ),
        "imap_capabilities" => apply_mail_capabilities(
            &mut draft.imap_capabilities,
            &mut draft.imap_capabilities_here,
            args,
            placed,
            name,
        ),
        "smtp_auth" => apply_mail_auth_mask(
            name,
            args,
            &mut draft.smtp_auth,
            &mut draft.smtp_auth_here,
            &[
                ("plain", crate::mail::MAIL_AUTH_PLAIN),
                ("login", crate::mail::MAIL_AUTH_LOGIN),
                ("cram-md5", crate::mail::MAIL_AUTH_CRAM_MD5),
                ("external", crate::mail::MAIL_AUTH_EXTERNAL),
                ("none", crate::mail::MAIL_AUTH_NONE),
            ],
            placed,
        ),
        "pop3_auth" => apply_mail_auth_mask(
            name,
            args,
            &mut draft.pop3_auth,
            &mut draft.pop3_auth_here,
            &[
                ("plain", crate::mail::MAIL_AUTH_PLAIN),
                ("apop", crate::mail::MAIL_AUTH_APOP),
                ("cram-md5", crate::mail::MAIL_AUTH_CRAM_MD5),
                ("external", crate::mail::MAIL_AUTH_EXTERNAL),
            ],
            placed,
        ),
        "imap_auth" => apply_mail_auth_mask(
            name,
            args,
            &mut draft.imap_auth,
            &mut draft.imap_auth_here,
            &[
                ("plain", crate::mail::MAIL_AUTH_PLAIN),
                ("login", crate::mail::MAIL_AUTH_LOGIN),
                ("cram-md5", crate::mail::MAIL_AUTH_CRAM_MD5),
                ("external", crate::mail::MAIL_AUTH_EXTERNAL),
            ],
            placed,
        ),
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
            Ok(())
        }
        "resolver_timeout" => {
            if draft.resolver_timeout_here {
                return Err(placed.invalid("resolver_timeout: директива уже задана на этом уровне"));
            }
            draft.resolver_timeout = parse_resolver_timeout(args, placed)?;
            draft.resolver_timeout_here = true;
            Ok(())
        }
        "set_real_ip_from" => {
            let text = one_string(args, placed)?;
            let net = crate::access::parse_net(&text)
                .map_err(|_| placed.invalid("set_real_ip_from: адрес"))?;
            if !draft.real_ip_from_here {
                draft.real_ip_from.clear();
                draft.real_ip_from_here = true;
            }
            draft.real_ip_from.push(net);
            Ok(())
        }
        _ => Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
}

/// Битовый набор механизмов `smtp_auth`/`pop3_auth`/`imap_auth`: zero args —
/// ошибка, токены case-insensitive, повторы допустимы; первая директива
/// уровня заменяет inherited, последующие на том же уровне дописываются.
pub(super) fn apply_mail_auth_mask(
    name: &str,
    args: &[String],
    slot: &mut Option<u8>,
    here: &mut bool,
    allowed: &[(&str, u8)],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен хотя бы один механизм")));
    }
    let mut mask = if *here { slot.unwrap_or(0) } else { 0 };
    for token in args {
        let lower = token.to_ascii_lowercase();
        let Some((_, bit)) = allowed.iter().find(|(candidate, _)| *candidate == lower) else {
            return Err(placed.invalid(format!("{name}: неизвестный механизм {token}")));
        };
        mask |= *bit;
    }
    *slot = Some(mask);
    *here = true;
    Ok(())
}

/// `auth_http_header name value` — значение литеральное (nginx не раскрывает
/// в нём переменные). Первая директива на уровне заменяет унаследованный
/// список, последующие дописывают; повторы имён разрешены. Имя — HTTP-token,
/// в значении запрещены управляющие байты (`\r`, `\n`, NUL и остальные
/// C0/DEL), иначе запрос к auth_http можно было бы расщепить.
pub(super) fn apply_mail_auth_header(
    headers: &mut Vec<AuthHttpHeader>,
    here: &mut bool,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if args.len() != 2 {
        return Err(placed.invalid("auth_http_header: имя и значение"));
    }
    let (name, value) = (&args[0], &args[1]);
    if !header_token(name) {
        return Err(placed.invalid("auth_http_header: имя"));
    }
    if value.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
        return Err(placed.invalid("auth_http_header: управляющий символ в значении"));
    }
    if !*here {
        headers.clear();
        *here = true;
    }
    headers.push(AuthHttpHeader {
        name: name.clone(),
        value: value.clone(),
    });
    Ok(())
}

/// Добавляет capabilities текущего уровня. Первая директива на уровне
/// перекрывает унаследованный список (как пустой массив в nginx до merge),
/// последующие директивы того же уровня дописывают значения.
pub(super) fn apply_mail_capabilities(
    slot: &mut Option<Vec<String>>,
    here: &mut bool,
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<(), ConfigError> {
    let values = parse_mail_capabilities(name, args, placed)?;
    if !*here {
        *slot = Some(Vec::new());
        *here = true;
    }
    if let Some(list) = slot.as_mut() {
        list.extend(values);
    }
    Ok(())
}

/// Строка capability не должна ломать формат ответа: перевод строки или
/// нулевой байт дали бы инъекцию собственной строки протокола.
pub(super) fn parse_mail_capabilities(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<Vec<String>, ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name}: нужен аргумент")));
    }
    let mut values = Vec::with_capacity(args.len());
    for arg in args {
        if arg.trim().is_empty() || arg.bytes().any(|byte| byte < 0x20 || byte == 0x7f) {
            return Err(placed.invalid(format!("{name}: недопустимый аргумент")));
        }
        values.push(arg.clone());
    }
    Ok(values)
}

pub(super) fn parse_starttls(args: &[String], placed: &Placed) -> Result<StartTls, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "on" => Ok(StartTls::On),
        "off" => Ok(StartTls::Off),
        "only" => Ok(StartTls::Only),
        _ => Err(placed.invalid("starttls: on, off или only")),
    }
}

pub(super) fn parse_auth_http(args: &[String], placed: &Placed) -> Result<MailAuth, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid("auth_http: есть в nginx, у нас пока нет"));
    }
    let Some((scheme, rest)) = raw.split_once("://") else {
        return Err(placed.invalid("auth_http: http://адрес"));
    };
    if scheme.eq_ignore_ascii_case("https") {
        return Err(placed.invalid("auth_http: есть в nginx, у нас пока нет"));
    }
    if !scheme.eq_ignore_ascii_case("http") {
        return Err(placed.invalid("auth_http: http://адрес"));
    }
    let (host_port, path) = rest
        .split_once('/')
        .ok_or_else(|| placed.invalid("auth_http: путь"))?;
    let path = format!("/{path}");
    if path
        .bytes()
        .any(|byte| byte < 0x20 || byte == 0x7f || byte == b' ')
    {
        return Err(placed.invalid("auth_http: путь"));
    }
    let (ip, name, port, host) = parse_auth_host(host_port, placed)?;
    Ok(MailAuth {
        host,
        port,
        name,
        ip,
        path,
    })
}

/// Split an `auth_http` authority into an optional numeric IP, an optional
/// hostname, the port and the text used for the `Host:` header. A plain
/// `localhost` keeps the project-wide legacy meaning of 127.0.0.1 (no DNS
/// query); every other hostname is resolved later (through the async DNS core
/// when a mail/server `resolver` is configured, otherwise once through the OS
/// at configuration time). IPv6 literals require brackets.
pub(super) fn parse_auth_host(
    host_port: &str,
    placed: &Placed,
) -> Result<(Option<IpAddr>, Option<String>, u16, String), ConfigError> {
    if let Some(rest) = host_port.strip_prefix('[') {
        let Some((ip_text, after)) = rest.split_once(']') else {
            return Err(placed.invalid("auth_http: адрес"));
        };
        let ip: IpAddr = ip_text
            .parse()
            .map_err(|_| placed.invalid("auth_http: адрес"))?;
        let Some(port_text) = after.strip_prefix(':') else {
            return Err(placed.invalid("auth_http: порт"));
        };
        let port = auth_port(port_text, placed)?;
        return Ok((Some(ip), None, port, format!("[{ip}]:{port}")));
    }
    if host_port.matches(':').count() != 1 {
        return Err(placed.invalid("auth_http: адрес"));
    }
    let Some((host_text, port_text)) = host_port.rsplit_once(':') else {
        return Err(placed.invalid("auth_http: порт"));
    };
    let port = auth_port(port_text, placed)?;
    if let Ok(ip) = host_text.parse::<IpAddr>() {
        return Ok((Some(ip), None, port, format!("{ip}:{port}")));
    }
    if host_text.eq_ignore_ascii_case("localhost") {
        return Ok((
            Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            None,
            port,
            format!("{host_text}:{port}"),
        ));
    }
    if !valid_dns_host(host_text) {
        return Err(placed.invalid("auth_http: адрес"));
    }
    Ok((
        None,
        Some(host_text.to_string()),
        port,
        format!("{host_text}:{port}"),
    ))
}

pub(super) fn auth_port(text: &str, placed: &Placed) -> Result<u16, ConfigError> {
    let port: u16 = text
        .parse()
        .map_err(|_| placed.invalid("auth_http: порт"))?;
    if port == 0 {
        return Err(placed.invalid("auth_http: порт"));
    }
    Ok(port)
}

pub(super) fn parse_mail(
    body: &[Stmt],
    base: &Path,
    limits: &mut Limits,
) -> Result<MailRuntime, ConfigError> {
    let mut draft = fresh_mail();
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                let value = parse_mail_server_name(args, &placed)?;
                set_once(
                    &mut draft.server_name,
                    &mut draft.server_name_here,
                    value,
                    &placed,
                    name,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_mail_ssl_directive(name) => {
                apply_mail_ssl(name, args, &placed, base, &mut draft.ssl)?;
            }
            Stmt::Dir { name, args, .. } if mail_proxy_tls_directive(name) => {
                apply_mail_proxy_tls(name, args, &placed, base, limits, &mut draft)?;
            }
            Stmt::Dir { name, args, .. } if mail_setting(name) => {
                apply_mail(name, args, &placed, base, &mut draft)?;
            }
            Stmt::Block { name, .. } if name == "server" => {}
            other => return Err(reject(other)),
        }
    }
    draft.commit_resolver();
    let mut doors = Vec::new();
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
                let built = parse_mail_server(body, &draft, base, &placed, limits)?;
                for (listen, implicit_tls, proxy_protocol) in built.listens {
                    if doors.iter().any(|door: &MailDoor| door.listen == listen) {
                        return Err(placed.invalid("listen повторяется"));
                    }
                    doors.push(MailDoor {
                        listen,
                        session: Arc::clone(&built.session),
                        implicit_tls,
                        proxy_protocol,
                    });
                }
            }
        }
    }
    if doors.is_empty() {
        return Err(ConfigError::Invalid("нет listen".into()));
    }
    Ok(MailRuntime { doors })
}

pub(super) fn parse_mail_server(
    body: &[Stmt],
    parent: &MailDraft,
    base: &Path,
    server_at: &Placed,
    limits: &mut Limits,
) -> Result<MailBuilt, ConfigError> {
    let mut draft = child_mail(parent);
    let mut local_ssl = SslDraft::default();
    let mut listens = Vec::new();
    let mut protocol = None;
    for stmt in body {
        let placed = place_of(stmt);
        match stmt {
            Stmt::Dir { name, args, .. } if name == "listen" => {
                let (addr, implicit_tls, proxy_protocol) = parse_mail_listen(args, &placed)?;
                if listens.iter().any(|(seen, _, _)| *seen == addr) {
                    return Err(placed.invalid("listen повторяется"));
                }
                listens.push((addr, implicit_tls, proxy_protocol));
            }
            Stmt::Dir { name, args, .. } if name == "protocol" => {
                if protocol.is_some() {
                    return Err(placed.invalid("protocol повторяется"));
                }
                protocol = Some(parse_mail_protocol(args, &placed)?);
            }
            Stmt::Dir { name, args, .. } if name == "server_name" => {
                let value = parse_mail_server_name(args, &placed)?;
                set_once(
                    &mut draft.server_name,
                    &mut draft.server_name_here,
                    value,
                    &placed,
                    name,
                )?;
            }
            Stmt::Dir { name, args, .. } if is_mail_ssl_directive(name) => {
                apply_mail_ssl(name, args, &placed, base, &mut local_ssl)?;
            }
            Stmt::Dir { name, args, .. } if mail_proxy_tls_directive(name) => {
                apply_mail_proxy_tls(name, args, &placed, base, limits, &mut draft)?;
            }
            Stmt::Dir { name, args, .. } if mail_setting(name) => {
                apply_mail(name, args, &placed, base, &mut draft)?;
            }
            other => return Err(reject(other)),
        }
    }
    draft.commit_resolver();
    if listens.is_empty() {
        return Err(server_at.invalid("нет listen"));
    }
    let Some(protocol) = protocol else {
        return Err(server_at.invalid("нет protocol"));
    };
    draft.ssl = local_ssl.over(&parent.ssl);
    let implicit_tls = listens.iter().any(|(_, ssl, _)| *ssl);
    let session = finish_mail_session(&draft, protocol, server_at, implicit_tls, limits)?;
    Ok(MailBuilt {
        listens,
        session: Arc::new(session),
    })
}

pub(super) fn parse_mail_protocol(
    args: &[String],
    placed: &Placed,
) -> Result<MailProtocol, ConfigError> {
    match one_string(args, placed)?.as_str() {
        "imap" => Ok(MailProtocol::Imap),
        "pop3" => Ok(MailProtocol::Pop3),
        "smtp" => Ok(MailProtocol::Smtp),
        other => Err(placed.invalid(format!("protocol: {other}"))),
    }
}

pub(super) fn parse_mail_listen(
    args: &[String],
    placed: &Placed,
) -> Result<(MailListen, bool, bool), ConfigError> {
    let Some(spec) = args.first() else {
        return Err(placed.invalid("listen без адреса"));
    };
    let mut ssl = false;
    let mut proxy_protocol = false;
    for flag in &args[1..] {
        match flag.as_str() {
            "ssl" => {
                if ssl {
                    return Err(placed.invalid("listen: параметр ssl повторяется"));
                }
                ssl = true;
            }
            "proxy_protocol" => {
                if proxy_protocol {
                    return Err(placed.invalid("listen: параметр proxy_protocol повторяется"));
                }
                proxy_protocol = true;
            }
            other => {
                return Err(placed.invalid(format!("listen: параметр {other} не принимается")));
            }
        }
    }
    let listen = if let Some(path) = spec.strip_prefix("unix:") {
        if ssl {
            return Err(placed.invalid("listen: ssl поддерживается только для TCP"));
        }
        MailListen::Unix(stream_unix_path(path, placed)?)
    } else {
        MailListen::Inet(parse_socket(spec).map_err(|err| placed.wrap(err))?)
    };
    Ok((listen, ssl, proxy_protocol))
}

pub(super) fn finish_mail_session(
    draft: &MailDraft,
    protocol: MailProtocol,
    placed: &Placed,
    implicit_tls: bool,
    limits: &mut Limits,
) -> Result<Session, ConfigError> {
    let Some(auth) = &draft.auth else {
        return Err(placed.invalid("нет auth_http"));
    };
    let auth_endpoint = finish_mail_auth(auth, draft.resolver.as_ref(), placed)?;
    let starttls = draft.starttls.unwrap_or(StartTls::Off);
    let configured_capabilities = match protocol {
        MailProtocol::Smtp => draft.smtp_capabilities.clone(),
        MailProtocol::Pop3 => draft.pop3_capabilities.clone(),
        MailProtocol::Imap => draft.imap_capabilities.clone(),
    };
    let capabilities = configured_capabilities.unwrap_or_else(|| {
        protocol
            .default_capabilities()
            .iter()
            .map(|capability| (*capability).to_string())
            .collect()
    });
    let verify_client = draft
        .ssl
        .verify_client
        .unwrap_or(crate::tls::ClientVerify::Off);
    let (tls, tls_setup) = if implicit_tls || starttls != StartTls::Off {
        let cert = draft
            .ssl
            .certificate
            .as_ref()
            .ok_or_else(|| placed.invalid("нет ssl_certificate"))?;
        let key = draft
            .ssl
            .key
            .as_ref()
            .ok_or_else(|| placed.invalid("нет ssl_certificate_key"))?;
        let (tls12, tls13) = draft.ssl.protocols.unwrap_or((true, true));
        let setup = crate::tls::build(crate::tls::TlsRequest {
            identities: vec![crate::tls::Identity {
                names: draft.server_name.iter().cloned().collect(),
                default: true,
                cert: cert.clone(),
                key: key.clone(),
                stapling: draft.ssl.stapling.clone(),
            }],
            tls12,
            tls13,
            client_ca: draft.ssl.client_ca.clone(),
            trusted_ca: draft.ssl.trusted_ca.clone(),
            verify_client,
            ocsp: crate::tls::ClientOcsp::Off,
            ocsp_responder: None,
            ocsp_cache: crate::tls::OcspCache::Off,
            crl: draft.ssl.crl.clone(),
            http2: false,
            alpn: Some(Vec::new()),
            acme_tls_alpn: false,
            staple_refresh: Vec::new(),
            ciphers: draft.ssl.ciphers.clone(),
            prefer_server_ciphers: draft.ssl.prefer_server_ciphers.unwrap_or(false),
            curves: draft.ssl.curves.clone().unwrap_or_default(),
            sessions: draft.ssl.sessions.clone(),
        })
        .map_err(|message| placed.invalid(message))?;
        for warning in &setup.warnings {
            limits.warnings.insert(warning.clone());
        }
        (Some(Arc::clone(&setup.config)), Some(setup))
    } else {
        (None, None)
    };
    if draft.proxy_tls.certificate.is_some() != draft.proxy_tls.key.is_some() {
        return Err(placed
            .invalid("proxy_ssl_certificate и proxy_ssl_certificate_key задаются только вместе"));
    }
    let proxy_tls = if draft.proxy_tls.on.unwrap_or(false) {
        let source = &draft.proxy_tls;
        let (tls12, tls13) = source.protocols.unwrap_or((true, true));
        let request = crate::tls::ClientTlsRequest {
            // Имя по умолчанию — адрес backend из auth_http — известен только
            // на соединении; build_client_config его не использует.
            name: source.name.clone().unwrap_or_default(),
            server_name: source.server_name.unwrap_or(false),
            verify: source.verify.unwrap_or(true),
            trusted: source.trusted_ca.clone(),
            tls12,
            tls13,
            client_cert: source.certificate.clone(),
            client_key: source.key.clone(),
            session_reuse: source.session_reuse.unwrap_or(true),
            ciphers: source.ciphers.clone(),
            crl: source.crl.clone(),
            http2: false,
            // Почтовые протоколы не используют ALPN, поэтому его не предлагаем.
            alpn: Some(Vec::new()),
            owner: crate::tls::TlsClientOwner::Mail,
        };
        let config =
            crate::tls::build_client_config(&request).map_err(|message| placed.invalid(message))?;
        Some(Arc::new(crate::mail::MailProxyTls {
            config: Arc::new(config),
            name: source.name.clone(),
            verify: request.verify,
            mtls: source.certificate.is_some(),
        }))
    } else {
        None
    };
    Ok(Session {
        protocol,
        auth: auth_endpoint,
        auth_path: auth.path.clone(),
        auth_timeout: draft
            .auth_timeout
            .unwrap_or_else(|| Duration::from_secs(60)),
        command_timeout: draft
            .command_timeout
            .unwrap_or_else(|| Duration::from_secs(60)),
        proxy_timeout: draft
            .proxy_timeout
            .unwrap_or_else(|| Duration::from_secs(600)),
        greeting_delay: draft.smtp_greeting_delay.unwrap_or(Duration::ZERO),
        max_errors: draft.max_errors.unwrap_or(5),
        starttls,
        tls,
        tls_setup,
        client_auth: verify_client != crate::tls::ClientVerify::Off,
        proxy_tls,
        proxy_protocol_out: draft.proxy_protocol.unwrap_or(false),
        xclient: draft.xclient.unwrap_or(true),
        proxy_smtp_auth: draft.proxy_smtp_auth.unwrap_or(false),
        proxy_pass_error_message: draft.proxy_pass_error_message.unwrap_or(false),
        server_name: draft.server_name.clone(),
        capabilities,
        smtp_auth: draft
            .smtp_auth
            .unwrap_or(crate::mail::MAIL_AUTH_PLAIN | crate::mail::MAIL_AUTH_LOGIN),
        pop3_auth: draft.pop3_auth.unwrap_or(crate::mail::MAIL_AUTH_PLAIN),
        imap_auth: draft.imap_auth.unwrap_or(crate::mail::MAIL_AUTH_PLAIN),
        auth_http_headers: draft.auth_headers.clone(),
        auth_http_pass_client_cert: draft.auth_pass_client_cert.unwrap_or(false),
        real_ip_from: draft.real_ip_from.clone(),
    })
}

/// Build the `auth_http` target for one mail server. Literal IPs and the
/// legacy `localhost` alias never query DNS. A hostname uses the asynchronous
/// resolver when one is effective for this server (no OS lookup happens at
/// configuration time); without a `resolver` the startup OS resolution is
/// kept, collecting every address (IPv4 first) for rotation/fallback.
pub(super) fn finish_mail_auth(
    auth: &MailAuth,
    resolver: Option<&Arc<crate::dns::Resolver>>,
    placed: &Placed,
) -> Result<AuthEndpoint, ConfigError> {
    if let Some(ip) = auth.ip {
        let mut endpoint = AuthEndpoint::literal(auth.host.clone(), auth.port, ip);
        // Keep the effective configuration visible, even though a literal
        // target never consults the resolver.
        endpoint.resolver = resolver.cloned();
        return Ok(endpoint);
    }
    let Some(name) = auth.name.as_ref() else {
        return Err(placed.invalid("auth_http: адрес"));
    };
    if let Some(resolver) = resolver {
        return Ok(AuthEndpoint::dynamic(
            auth.host.clone(),
            auth.port,
            name.clone(),
            Arc::clone(resolver),
        ));
    }
    let addrs = os_resolve_host(name, auth.port)
        .map_err(|err| placed.invalid(format!("auth_http: не удалось разрешить {name}: {err}")))?;
    if addrs.is_empty() {
        return Err(placed.invalid(format!("auth_http: имя {name} не разрешается в адрес")));
    }
    Ok(AuthEndpoint::static_host(
        auth.host.clone(),
        auth.port,
        name.clone(),
        addrs,
    ))
}

pub(super) fn parse_mail_server_name(
    args: &[String],
    placed: &Placed,
) -> Result<String, ConfigError> {
    let name = one_string(args, placed)?;
    let ok = !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'));
    if !ok {
        return Err(placed.invalid("server_name"));
    }
    Ok(name)
}
