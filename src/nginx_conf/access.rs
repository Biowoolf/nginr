use super::*;

#[derive(Clone)]
pub(super) struct AccessDraft {
    pub(super) rules: Vec<Rule>,
    pub(super) rules_here: bool,
    pub(super) satisfy: Option<Satisfy>,
    pub(super) realm: Option<BasicChoice>,
    pub(super) user_file: Option<PathBuf>,
    pub(super) auth_request: Option<AuthChoice>,
    pub(super) auth_request_sets: Vec<AuthSet>,
    pub(super) auth_sets_here: bool,
    pub(super) trusted: Vec<crate::access::Net>,
    pub(super) trusted_here: bool,
    pub(super) real_header: Option<RealHeader>,
    pub(super) real_recursive: Option<bool>,
    pub(super) conn: Vec<DraftConn>,
    pub(super) conn_here: bool,
    pub(super) req: Vec<DraftReq>,
    pub(super) req_here: bool,
    pub(super) conn_status: Option<u16>,
    pub(super) conn_dry: Option<bool>,
    pub(super) conn_log: Option<access::LogLevel>,
    pub(super) req_status: Option<u16>,
    pub(super) req_dry: Option<bool>,
    pub(super) req_log: Option<access::LogLevel>,
    /// Скалярные limit-директивы, уже заданные на этом уровне (nginx
    /// отвергает их повтор как duplicate). Сбрасывается в дочернем блоке.
    pub(super) seen_limit_scalars: Vec<String>,
    pub(super) limit_except: Option<LimitExceptDraft>,
    pub(super) internal: bool,
}

#[derive(Clone)]
pub(super) struct LimitExceptDraft {
    pub(super) methods: access::MethodMask,
    pub(super) rules: Vec<Rule>,
    pub(super) rules_here: bool,
    pub(super) realm: Option<BasicChoice>,
    pub(super) user_file: Option<PathBuf>,
}

#[derive(Clone)]
pub(super) enum BasicChoice {
    Off,
    Realm(String),
}

#[derive(Clone)]
pub(super) enum AuthChoice {
    Off,
    Uri(String),
}

#[derive(Clone)]
pub(super) struct DraftConn {
    pub(super) name: String,
    pub(super) limit: u64,
}

#[derive(Clone)]
pub(super) struct DraftReq {
    pub(super) name: String,
    pub(super) burst: u32,
    pub(super) nodelay: bool,
    pub(super) delay: u32,
}

pub(super) fn fresh_access() -> AccessDraft {
    AccessDraft {
        rules: Vec::new(),
        rules_here: false,
        satisfy: None,
        realm: None,
        user_file: None,
        auth_request: None,
        auth_request_sets: Vec::new(),
        auth_sets_here: false,
        trusted: Vec::new(),
        trusted_here: false,
        real_header: None,
        real_recursive: None,
        conn: Vec::new(),
        conn_here: false,
        req: Vec::new(),
        req_here: false,
        conn_status: None,
        conn_dry: None,
        conn_log: None,
        req_status: None,
        req_dry: None,
        req_log: None,
        seen_limit_scalars: Vec::new(),
        limit_except: None,
        internal: false,
    }
}

pub(super) fn child_access(parent: &AccessDraft) -> AccessDraft {
    let mut child = parent.clone();
    child.rules_here = false;
    child.trusted_here = false;
    child.conn_here = false;
    child.req_here = false;
    child.seen_limit_scalars.clear();
    // Собственный список auth_request_set начинает новую область: первая
    // директива на уровне очистит унаследованный список, а без неё он
    // останется прежним (merge_ptr_value в nginx).
    child.auth_sets_here = false;
    // limit_except и internal — директивы только location; вложенным
    // http/server/location они не передаются.
    child.limit_except = None;
    child.internal = false;
    child
}

pub(super) fn finish_access(draft: &AccessDraft, zones: &Zones) -> Result<Access, ConfigError> {
    let users = if let Some(path) = &draft.user_file {
        Some(Arc::new(
            access::load_users(path).map_err(ConfigError::Invalid)?,
        ))
    } else {
        None
    };
    let basic = match &draft.realm {
        Some(BasicChoice::Realm(realm)) => {
            let users = users.clone().ok_or_else(|| {
                ConfigError::Invalid("auth_basic без auth_basic_user_file".into())
            })?;
            Some(BasicAuth {
                realm: realm.clone(),
                users,
            })
        }
        Some(BasicChoice::Off) | None => None,
    };
    let limit_except = match &draft.limit_except {
        None => None,
        Some(limit) => {
            // Вложенный блок наследует `auth_basic` и `auth_basic_user_file`
            // по отдельности, как два независимых merge в nginx.
            let inner_users = if let Some(path) = &limit.user_file {
                Some(Arc::new(
                    access::load_users(path).map_err(ConfigError::Invalid)?,
                ))
            } else {
                users.clone()
            };
            let inner_basic = match &limit.realm {
                Some(BasicChoice::Realm(realm)) => {
                    let inner_users = inner_users.ok_or_else(|| {
                        ConfigError::Invalid(
                            "limit_except: auth_basic без auth_basic_user_file".into(),
                        )
                    })?;
                    Some(BasicAuth {
                        realm: realm.clone(),
                        users: inner_users,
                    })
                }
                Some(BasicChoice::Off) => None,
                None => match &basic {
                    Some(parent) => {
                        let users = inner_users.unwrap_or_else(|| parent.users.clone());
                        Some(BasicAuth {
                            realm: parent.realm.clone(),
                            users,
                        })
                    }
                    None => None,
                },
            };
            let rules = if limit.rules_here {
                limit.rules.clone()
            } else {
                draft.rules.clone()
            };
            Some(LimitExcept {
                methods: limit.methods,
                rules,
                basic: inner_basic,
            })
        }
    };
    let auth_request = match &draft.auth_request {
        Some(AuthChoice::Uri(uri)) => Some(uri.clone()),
        Some(AuthChoice::Off) | None => None,
    };
    let mut conn = Vec::new();
    for item in &draft.conn {
        let zone = zones
            .conn(&item.name)
            .ok_or_else(|| ConfigError::Invalid(format!("нет zone {}", item.name)))?;
        conn.push(ConnLimit {
            zone,
            limit: item.limit,
        });
    }
    let mut req = Vec::new();
    for item in &draft.req {
        let zone = zones
            .req(&item.name)
            .ok_or_else(|| ConfigError::Invalid(format!("нет zone {}", item.name)))?;
        req.push(ReqLimit {
            zone,
            burst: item.burst,
            nodelay: item.nodelay,
            delay: item.delay,
        });
    }
    Ok(Access {
        rules: draft.rules.clone(),
        satisfy: draft.satisfy.unwrap_or(Satisfy::All),
        basic,
        auth_request,
        auth_request_sets: draft.auth_request_sets.clone(),
        real_ip: RealIp {
            from: draft.trusted.clone(),
            header: draft.real_header.unwrap_or(RealHeader::XRealIp),
            recursive: draft.real_recursive.unwrap_or(false),
        },
        conn,
        req,
        conn_status: draft.conn_status.unwrap_or(503),
        conn_dry_run: draft.conn_dry.unwrap_or(false),
        conn_log_level: draft.conn_log.unwrap_or_default(),
        req_status: draft.req_status.unwrap_or(503),
        req_dry_run: draft.req_dry.unwrap_or(false),
        req_log_level: draft.req_log.unwrap_or_default(),
        limit_except,
        internal: draft.internal,
    })
}

pub(super) fn is_access_directive(name: &str) -> bool {
    matches!(
        name,
        "allow"
            | "deny"
            | "satisfy"
            | "auth_basic"
            | "auth_basic_user_file"
            | "auth_request"
            | "auth_request_set"
            | "real_ip_header"
            | "real_ip_recursive"
            | "set_real_ip_from"
            | "limit_conn"
            | "limit_conn_status"
            | "limit_conn_dry_run"
            | "limit_conn_log_level"
            | "limit_req"
            | "limit_req_status"
            | "limit_req_dry_run"
            | "limit_req_log_level"
            | "proxy_protocol"
    )
}

/// Разбор location-only блока `limit_except`. Внутри допустимы только
/// allow/deny/auth_basic/auth_basic_user_file; пустой список методов,
/// неизвестные методы, `all` и повторный блок в том же location отвергаются.
/// Повтор метода в списке безвреден и допустим, как в nginx.
pub(super) fn apply_limit_except(
    args: &[String],
    body: &[Stmt],
    placed: &Placed,
    base: &Path,
    draft: &mut AccessDraft,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<(), ConfigError> {
    if draft.limit_except.is_some() {
        return Err(placed.invalid("limit_except повторяется"));
    }
    if args.is_empty() {
        return Err(placed.invalid("limit_except: нужен хотя бы один метод"));
    }
    let mut methods = access::MethodMask::default();
    for arg in args {
        if !methods.insert_config(arg) {
            return Err(placed.invalid(format!("limit_except: неизвестный метод {arg}")));
        }
    }
    methods.finish_config();

    let mut inner = fresh_access();
    for stmt in body {
        let here = place_of(stmt);
        let (name, inner_args) = match stmt {
            Stmt::Dir { name, args, .. } => (name.as_str(), args.as_slice()),
            Stmt::Block { name, .. } => {
                return Err(here.invalid(format!("limit_except: блок {name} не принимается")));
            }
        };
        match name {
            "allow" | "deny" | "auth_basic" | "auth_basic_user_file" => {
                apply_access(name, inner_args, &here, base, &mut inner, known, owners)?;
            }
            _ => {
                return Err(here.invalid(format!("limit_except: директива {name} не принимается")));
            }
        }
    }
    draft.limit_except = Some(LimitExceptDraft {
        methods,
        rules: inner.rules,
        rules_here: inner.rules_here,
        realm: inner.realm,
        user_file: inner.user_file,
    });
    Ok(())
}

pub(super) fn apply_access(
    name: &str,
    args: &[String],
    placed: &Placed,
    base: &Path,
    draft: &mut AccessDraft,
    known: &HashSet<String>,
    owners: &mut HashMap<String, &'static str>,
) -> Result<(), ConfigError> {
    match name {
        "allow" | "deny" => push_rule(name == "allow", args, placed, draft)?,
        "satisfy" => {
            let value = one_string(args, placed)?;
            draft.satisfy = Some(match value.as_str() {
                "all" => Satisfy::All,
                "any" => Satisfy::Any,
                _ => return Err(placed.invalid("satisfy: all или any")),
            });
        }
        "auth_basic" => {
            let value = one_string(args, placed)?;
            draft.realm = Some(if value == "off" {
                BasicChoice::Off
            } else if access::realm_ok(&value) {
                BasicChoice::Realm(value)
            } else {
                return Err(placed.invalid("auth_basic: перевод строки"));
            });
        }
        "auth_basic_user_file" => {
            let path = config_file(base, &one_string(args, placed)?, placed, name)?;
            draft.user_file = Some(path);
        }
        "auth_request" => {
            let value = one_string(args, placed)?;
            draft.auth_request = Some(if value == "off" {
                AuthChoice::Off
            } else if value.contains('$') {
                return Err(placed.invalid("auth_request: есть в nginx, у нас пока нет"));
            } else if !value.starts_with('/')
                || value
                    .bytes()
                    .any(|byte| matches!(byte, b'\r' | b'\n' | 0 | b' '))
            {
                return Err(placed.invalid("auth_request: uri"));
            } else {
                AuthChoice::Uri(value)
            });
        }
        "auth_request_set" => {
            let set = parse_auth_request_set(args, placed, known, owners)?;
            if !draft.auth_sets_here {
                draft.auth_request_sets.clear();
                draft.auth_sets_here = true;
            }
            draft.auth_request_sets.push(set);
        }
        "proxy_protocol" => {
            return Err(placed.invalid(format!("{name}: есть в nginx, у нас пока нет")));
        }
        "real_ip_header" => {
            let value = one_string(args, placed)?;
            draft.real_header = Some(match value.as_str() {
                "X-Real-IP" => RealHeader::XRealIp,
                "X-Forwarded-For" => RealHeader::XForwardedFor,
                "proxy_protocol" => RealHeader::ProxyProtocol,
                _ => {
                    return Err(placed
                        .invalid("real_ip_header: X-Real-IP, X-Forwarded-For или proxy_protocol"))
                }
            });
        }
        "real_ip_recursive" => draft.real_recursive = Some(on_off(args, placed, name)?),
        "set_real_ip_from" => push_trusted(args, placed, draft)?,
        "limit_conn" => push_conn(args, placed, draft)?,
        "limit_conn_status" => {
            access_scalar_once(draft, name, placed)?;
            draft.conn_status = Some(limit_status(args, placed, name)?);
        }
        "limit_conn_dry_run" => {
            access_scalar_once(draft, name, placed)?;
            draft.conn_dry = Some(on_off(args, placed, name)?);
        }
        "limit_conn_log_level" => {
            access_scalar_once(draft, name, placed)?;
            draft.conn_log = Some(limit_log_level(args, placed, name)?);
        }
        "limit_req" => push_req(args, placed, draft)?,
        "limit_req_status" => {
            access_scalar_once(draft, name, placed)?;
            draft.req_status = Some(limit_status(args, placed, name)?);
        }
        "limit_req_dry_run" => {
            access_scalar_once(draft, name, placed)?;
            draft.req_dry = Some(on_off(args, placed, name)?);
        }
        "limit_req_log_level" => {
            access_scalar_once(draft, name, placed)?;
            draft.req_log = Some(limit_log_level(args, placed, name)?);
        }
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    }
    Ok(())
}

/// Отметить скалярную limit-директиву на текущем уровне; повтор в том же
/// блоке — duplicate, в дочернем контексте — обычное наследование/override.
pub(super) fn access_scalar_once(
    draft: &mut AccessDraft,
    name: &str,
    placed: &Placed,
) -> Result<(), ConfigError> {
    if draft.seen_limit_scalars.iter().any(|seen| seen == name) {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    draft.seen_limit_scalars.push(name.to_string());
    Ok(())
}

pub(super) fn push_rule(
    allow: bool,
    args: &[String],
    placed: &Placed,
    draft: &mut AccessDraft,
) -> Result<(), ConfigError> {
    let text = one_string(args, placed)?;
    if text.starts_with("unix:") {
        return Err(placed.invalid("unix: есть в nginx, у нас пока нет"));
    }
    let target = if text == "all" {
        AccessTarget::All
    } else {
        AccessTarget::Net(
            access::parse_net(&text).map_err(|_| placed.invalid(format!("{text}: адрес")))?,
        )
    };
    if !draft.rules_here {
        draft.rules.clear();
        draft.rules_here = true;
    }
    draft.rules.push(Rule { allow, target });
    Ok(())
}

pub(super) fn push_trusted(
    args: &[String],
    placed: &Placed,
    draft: &mut AccessDraft,
) -> Result<(), ConfigError> {
    let text = one_string(args, placed)?;
    if text.starts_with("unix:") {
        return Err(placed.invalid("unix: есть в nginx, у нас пока нет"));
    }
    let net = access::parse_net(&text).map_err(|_| placed.invalid("set_real_ip_from: адрес"))?;
    if !draft.trusted_here {
        draft.trusted.clear();
        draft.trusted_here = true;
    }
    draft.trusted.push(net);
    Ok(())
}

pub(super) fn push_conn(
    args: &[String],
    placed: &Placed,
    draft: &mut AccessDraft,
) -> Result<(), ConfigError> {
    if args.len() != 2 || !zone_name(&args[0]) {
        return Err(placed.invalid("limit_conn: зона и число"));
    }
    let limit = parse_u32(&args[1]).map_err(|_| placed.invalid("limit_conn: число"))?;
    if limit == 0 {
        return Err(placed.invalid("limit_conn вне диапазона"));
    }
    if !draft.conn_here {
        draft.conn.clear();
        draft.conn_here = true;
    }
    draft.conn.push(DraftConn {
        name: args[0].clone(),
        limit: u64::from(limit),
    });
    Ok(())
}

pub(super) fn push_req(
    args: &[String],
    placed: &Placed,
    draft: &mut AccessDraft,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid("limit_req: zone"));
    }
    let mut name = None;
    let mut burst = 0u32;
    let mut nodelay = false;
    let mut delay = None;
    for arg in args {
        if let Some(zone) = arg.strip_prefix("zone=") {
            if name.is_some() || !zone_name(zone) {
                return Err(placed.invalid("limit_req: zone"));
            }
            name = Some(zone.to_string());
        } else if let Some(number) = arg.strip_prefix("burst=") {
            let value = parse_u32(number).map_err(|_| placed.invalid("limit_req: burst"))?;
            burst = value;
        } else if let Some(number) = arg.strip_prefix("delay=") {
            let value = parse_u32(number).map_err(|_| placed.invalid("limit_req: delay"))?;
            delay = Some(value);
        } else if arg == "nodelay" {
            nodelay = true;
        } else {
            return Err(placed.invalid("limit_req: есть в nginx, у нас пока нет"));
        }
    }
    let Some(name) = name else {
        return Err(placed.invalid("limit_req: zone"));
    };
    if nodelay && delay.is_some() {
        return Err(placed.invalid("limit_req: nodelay и delay= несовместимы"));
    }
    if !draft.req_here {
        draft.req.clear();
        draft.req_here = true;
    }
    draft.req.push(DraftReq {
        name,
        burst,
        nodelay,
        delay: delay.unwrap_or(0),
    });
    Ok(())
}

pub(super) fn limit_status(
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<u16, ConfigError> {
    let value = one_u32(args, placed)?;
    if !(400..600).contains(&value) {
        return Err(placed.invalid(format!("{name}: код")));
    }
    Ok(value as u16)
}

pub(super) fn zone_name(text: &str) -> bool {
    let mut chars = text.bytes();
    match chars.next() {
        Some(b'A'..=b'Z' | b'a'..=b'z' | b'_') => {}
        _ => return false,
    }
    chars.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

pub(super) fn zone_key(
    text: &str,
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<vars::Template, ConfigError> {
    vars::parse_template(text, false, known).map_err(|err| placed.invalid(err))
}

pub(super) fn zone_spec(text: &str, placed: &Placed) -> Result<(String, u64), ConfigError> {
    let Some(rest) = text.strip_prefix("zone=") else {
        return Err(placed.invalid("zone=имя:размер"));
    };
    let Some((name, size)) = rest.split_once(':') else {
        return Err(placed.invalid("zone=имя:размер"));
    };
    if !zone_name(name) {
        return Err(placed.invalid("имя zone"));
    }
    let size = parse_size(size).map_err(|_| placed.invalid("размер zone"))?;
    if size == 0 {
        return Err(placed.invalid("размер zone 0"));
    }
    Ok((name.to_string(), size))
}

pub(super) fn conn_zone(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(vars::Template, String, u64), ConfigError> {
    if args.len() != 2 {
        return Err(placed.invalid("limit_conn_zone: есть в nginx, у нас пока нет"));
    }
    let key = zone_key(&args[0], placed, known)?;
    let (name, size) = zone_spec(&args[1], placed)?;
    Ok((key, name, size))
}

pub(super) fn req_zone(
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(vars::Template, String, u64, i64), ConfigError> {
    if args.len() != 3 {
        return Err(placed.invalid("limit_req_zone: есть в nginx, у нас пока нет"));
    }
    let key = zone_key(&args[0], placed, known)?;
    let (name, size) = zone_spec(&args[1], placed)?;
    let Some(rate) = args[2].strip_prefix("rate=") else {
        return Err(placed.invalid("limit_req_zone: rate"));
    };
    let rate = access::parse_rate(rate).map_err(|_| placed.invalid("limit_req_zone: rate"))?;
    Ok((key, name, size, rate))
}

/// Уровень журнала `limit_conn_log_level`/`limit_req_log_level`: набор
/// уровней nginx от debug до emerg.
pub(super) fn limit_log_level(
    args: &[String],
    placed: &Placed,
    name: &str,
) -> Result<access::LogLevel, ConfigError> {
    let value = one_string(args, placed)?;
    match value.as_str() {
        "info" => Ok(access::LogLevel::Info),
        "notice" => Ok(access::LogLevel::Notice),
        "warn" => Ok(access::LogLevel::Warn),
        "error" => Ok(access::LogLevel::Error),
        _ => Err(placed.invalid(format!("{name}: info, notice, warn или error"))),
    }
}
