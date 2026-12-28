use super::*;

#[derive(Clone)]
pub(super) struct ProtoDraft {
    /// `(имя, значение, if_not_empty)`.
    pub(super) params: Vec<(String, vars::Template, bool)>,
    pub(super) hide: Vec<String>,
    pub(super) connect: Option<Duration>,
    pub(super) read: Option<Duration>,
    pub(super) send: Option<Duration>,
    pub(super) next_error: bool,
    pub(super) next_timeout: bool,
    pub(super) next_non_idempotent: bool,
    /// `*_next_upstream invalid_header` for FastCGI/SCGI/uWSGI (nginx
    /// `NGX_HTTP_UPSTREAM_FT_INVALID_HEADER`); memcached rejects the token and
    /// uses `invalid_response`.
    pub(super) next_invalid_header: bool,
    pub(super) intercept_errors: Option<bool>,
    pub(super) intercept_errors_local: bool,
    pub(super) next_upstream_timeout: Option<Duration>,
    pub(super) next_upstream_timeout_local: bool,
    pub(super) next_upstream_tries: Option<u32>,
    pub(super) next_upstream_tries_local: bool,
    pub(super) pass_request_headers: Option<bool>,
    pub(super) pass_request_headers_local: bool,
    pub(super) pass_request_body: Option<bool>,
    pub(super) pass_request_body_local: bool,
    pub(super) key: Option<vars::Template>,
    pub(super) index: Option<String>,
    pub(super) split: Option<regex::Regex>,
    pub(super) index_local: bool,
    pub(super) split_local: bool,
    pub(super) keep_conn: Option<bool>,
    pub(super) keep_conn_local: bool,
    /// `fastcgi_buffering on|off` (nginx default on). `None` inherits the
    /// value from the enclosing http/server/location context.
    pub(super) buffering: Option<bool>,
    pub(super) buffering_local: bool,
    /// `*_request_buffering on|off` (nginx default on). `None` inherits.
    pub(super) request_buffering: Option<bool>,
    pub(super) request_buffering_local: bool,
    /// `*_ignore_headers`: bit mask. The first directive of a level replaces
    /// the inherited mask; later directives on the same level OR more bits.
    pub(super) ignore_headers: u32,
    pub(super) ignore_headers_local: bool,
    /// `uwsgi_modifier1` / `uwsgi_modifier2` (0..=255, default 0).
    pub(super) modifier1: Option<u8>,
    pub(super) modifier1_local: bool,
    pub(super) modifier2: Option<u8>,
    pub(super) modifier2_local: bool,
    /// `memcached_gzip_flag`: test this bit in the VALUE flags (default 0 =
    /// disabled). Only meaningful for the memcached family.
    pub(super) gzip_flag: Option<u32>,
    pub(super) gzip_flag_local: bool,
    /// `memcached_bind`: `None` inherits, `Some(None)` is `off`, and
    /// `Some(Some(..))` is a static local endpoint.
    pub(super) bind: Option<Option<crate::proxy::ProxyBind>>,
    pub(super) bind_local: bool,
    /// `memcached_socket_keepalive` (nginx default off).
    pub(super) socket_keepalive: Option<bool>,
    pub(super) socket_keepalive_local: bool,
    /// Extra `memcached_next_upstream` bitmask values (nginx open source).
    pub(super) next_invalid_response: bool,
    pub(super) next_not_found: bool,
    /// A `*_next_upstream` directive was already seen at this context level.
    /// The nginx bitmask setter ORs repeated occurrences at one level and
    /// only replaces the inherited value on the first local occurrence.
    pub(super) next_upstream_local: bool,
    /// `off` was selected locally; nginx merges it to a disabled bitmask.
    pub(super) next_off: bool,
    /// `*_cache zone|off` для FastCGI, SCGI и uWSGI. `None` наследует; `Some(None)` — `off`.
    pub(super) cache_zone: Option<Option<String>>,
    pub(super) cache_local: bool,
    pub(super) cache_key: Option<vars::Template>,
    pub(super) cache_key_local: bool,
    pub(super) cache_valid: Vec<CacheTime>,
    pub(super) cache_valid_local: bool,
    pub(super) cache_methods: Option<Vec<String>>,
    pub(super) cache_methods_local: bool,
    /// `*_cache_lock on|off` для FastCGI, SCGI и uWSGI. `None` наследует.
    pub(super) cache_lock: Option<bool>,
    pub(super) cache_lock_local: bool,
    pub(super) cache_lock_timeout: Option<Duration>,
    pub(super) cache_lock_timeout_local: bool,
    pub(super) cache_lock_age: Option<Duration>,
    pub(super) cache_lock_age_local: bool,
    /// `*_cache_use_stale` terms for FastCGI, SCGI and uWSGI. First directive
    /// of a level replaces the inherited set; later directives on the same
    /// level accumulate.
    pub(super) cache_stale_error: bool,
    pub(super) cache_stale_timeout: bool,
    pub(super) cache_stale_invalid_header: bool,
    pub(super) cache_stale_updating: bool,
    pub(super) cache_stale_http_500: bool,
    pub(super) cache_stale_http_502: bool,
    pub(super) cache_stale_http_503: bool,
    pub(super) cache_stale_http_504: bool,
    pub(super) cache_stale_http_403: bool,
    pub(super) cache_stale_http_404: bool,
    pub(super) cache_stale_http_429: bool,
    pub(super) cache_stale_local: bool,
    /// `*_cache_use_stale off` on this level: clears the set even if
    /// other terms are present, and later directives of this level cannot
    /// turn terms back on.
    pub(super) cache_stale_off_local: bool,
    /// `*_cache_bypass`: условия отказа от чтения из кэша. Первая
    /// директива уровня заменяет унаследованный список, следующие копятся.
    pub(super) cache_bypass: Vec<vars::Template>,
    pub(super) bypass_here: bool,
    /// `*_no_cache`: условия отказа от сохранения ответа в кэш.
    pub(super) cache_no_cache: Vec<vars::Template>,
    pub(super) no_cache_here: bool,
    /// `*_cache_min_uses`. `None` наследует; по умолчанию 1.
    pub(super) cache_min_uses: Option<u64>,
    pub(super) min_uses_here: bool,
    /// `*_cache_revalidate on|off`. `None` наследует; по умолчанию off.
    pub(super) cache_revalidate: Option<bool>,
    pub(super) revalidate_here: bool,
    /// `*_cache_background_update on|off`. `None` наследует; по умолчанию off.
    pub(super) cache_background_update: Option<bool>,
    pub(super) background_update_here: bool,
    /// `*_buffer_size` for FastCGI, SCGI and uWSGI. `None` inherits; unset
    /// keeps the historical 64 KiB header cap.
    pub(super) buffer_size: Option<usize>,
    pub(super) buffer_size_local: bool,
    /// `*_buffers number size`. `None` inherits; unset keeps the historical
    /// 8 MiB buffered body cap.
    pub(super) buffers_count: Option<usize>,
    pub(super) buffers_size: Option<usize>,
    pub(super) buffers_local: bool,
    /// `*_busy_buffers_size`. `None` inherits; merge fills a default.
    pub(super) busy_buffers_size: Option<usize>,
    pub(super) busy_buffers_size_local: bool,
    /// `*_max_temp_file_size`. `None` inherits; unset default 1024m. `0`
    /// disables response temp files.
    pub(super) max_temp_file_size: Option<u64>,
    pub(super) max_temp_file_size_local: bool,
    /// `*_temp_file_write_size`. `None` inherits; merge fills a default.
    pub(super) temp_file_write_size: Option<usize>,
    pub(super) temp_file_write_size_local: bool,
    /// `*_temp_path path [level...]`. `None` inherits; unset uses the family
    /// default directory and levels `[1, 2]`.
    pub(super) temp_path: Option<(PathBuf, Vec<usize>)>,
    pub(super) temp_path_local: bool,
    /// `*_socket_rcvbuf`. `None` inherits; unset default 0 leaves the OS
    /// receive buffer. `0` cancels an inherited non-zero value.
    pub(super) socket_rcvbuf: Option<usize>,
    pub(super) socket_rcvbuf_local: bool,
    /// `*_socket_sndbuf`. `None` inherits; unset default 0 leaves the OS
    /// send buffer. `0` cancels an inherited non-zero value.
    pub(super) socket_sndbuf: Option<usize>,
    pub(super) socket_sndbuf_local: bool,
    /// `*_send_lowat`. `None` inherits; unset default 0. Parsed on every
    /// platform; Linux, Solaris and Windows ignore a non-zero value at runtime.
    pub(super) send_lowat: Option<usize>,
    pub(super) send_lowat_local: bool,
}

#[derive(Clone)]
pub(super) struct AppsDraft {
    pub(super) fastcgi: ProtoDraft,
    pub(super) scgi: ProtoDraft,
    pub(super) uwsgi: ProtoDraft,
    pub(super) memcached: ProtoDraft,
}

pub(super) struct ParsedApp {
    pub(super) directive: &'static str,
    pub(super) kind: crate::apps::Kind,
    pub(super) target: AppTarget,
}

pub(super) enum AppTarget {
    Addr(SocketAddr),
    Name(String),
    Host { host: String, port: u16 },
    Unix(PathBuf),
}

pub(super) fn fresh_proto() -> ProtoDraft {
    ProtoDraft {
        params: Vec::new(),
        hide: Vec::new(),
        connect: None,
        read: None,
        send: None,
        next_error: true,
        next_timeout: true,
        next_non_idempotent: false,
        next_invalid_header: false,
        intercept_errors: None,
        intercept_errors_local: false,
        next_upstream_timeout: None,
        next_upstream_timeout_local: false,
        next_upstream_tries: None,
        next_upstream_tries_local: false,
        pass_request_headers: None,
        pass_request_headers_local: false,
        pass_request_body: None,
        pass_request_body_local: false,
        key: None,
        index: None,
        split: None,
        index_local: false,
        split_local: false,
        keep_conn: None,
        keep_conn_local: false,
        buffering: None,
        buffering_local: false,
        request_buffering: None,
        request_buffering_local: false,
        ignore_headers: 0,
        ignore_headers_local: false,
        modifier1: None,
        modifier1_local: false,
        modifier2: None,
        modifier2_local: false,
        gzip_flag: None,
        gzip_flag_local: false,
        bind: None,
        bind_local: false,
        socket_keepalive: None,
        socket_keepalive_local: false,
        next_invalid_response: false,
        next_not_found: false,
        next_upstream_local: false,
        next_off: false,
        cache_zone: None,
        cache_local: false,
        cache_key: None,
        cache_key_local: false,
        cache_valid: Vec::new(),
        cache_valid_local: false,
        cache_methods: None,
        cache_methods_local: false,
        cache_lock: None,
        cache_lock_local: false,
        cache_lock_timeout: None,
        cache_lock_timeout_local: false,
        cache_lock_age: None,
        cache_lock_age_local: false,
        cache_stale_error: false,
        cache_stale_timeout: false,
        cache_stale_invalid_header: false,
        cache_stale_updating: false,
        cache_stale_http_500: false,
        cache_stale_http_502: false,
        cache_stale_http_503: false,
        cache_stale_http_504: false,
        cache_stale_http_403: false,
        cache_stale_http_404: false,
        cache_stale_http_429: false,
        cache_stale_local: false,
        cache_stale_off_local: false,
        cache_bypass: Vec::new(),
        bypass_here: false,
        cache_no_cache: Vec::new(),
        no_cache_here: false,
        cache_min_uses: None,
        min_uses_here: false,
        cache_revalidate: None,
        revalidate_here: false,
        cache_background_update: None,
        background_update_here: false,
        buffer_size: None,
        buffer_size_local: false,
        buffers_count: None,
        buffers_size: None,
        buffers_local: false,
        busy_buffers_size: None,
        busy_buffers_size_local: false,
        max_temp_file_size: None,
        max_temp_file_size_local: false,
        temp_file_write_size: None,
        temp_file_write_size_local: false,
        temp_path: None,
        temp_path_local: false,
        socket_rcvbuf: None,
        socket_rcvbuf_local: false,
        socket_sndbuf: None,
        socket_sndbuf_local: false,
        send_lowat: None,
        send_lowat_local: false,
    }
}

pub(super) fn fresh_apps() -> AppsDraft {
    AppsDraft {
        fastcgi: fresh_proto(),
        scgi: fresh_proto(),
        uwsgi: fresh_proto(),
        memcached: fresh_proto(),
    }
}

pub(super) fn child_apps(parent: &AppsDraft) -> AppsDraft {
    let mut child = parent.clone();
    for draft in [
        &mut child.fastcgi,
        &mut child.scgi,
        &mut child.uwsgi,
        &mut child.memcached,
    ] {
        // Values inherit from the parent; the "already set in this context"
        // marks belong to the context only (nginx's duplicate detection).
        draft.index_local = false;
        draft.split_local = false;
        draft.keep_conn_local = false;
        draft.buffering_local = false;
        draft.request_buffering_local = false;
        draft.ignore_headers_local = false;
        draft.intercept_errors_local = false;
        draft.next_upstream_timeout_local = false;
        draft.next_upstream_tries_local = false;
        draft.pass_request_headers_local = false;
        draft.pass_request_body_local = false;
        draft.modifier1_local = false;
        draft.modifier2_local = false;
        draft.gzip_flag_local = false;
        draft.bind_local = false;
        draft.socket_keepalive_local = false;
        draft.next_upstream_local = false;
        draft.cache_local = false;
        draft.cache_key_local = false;
        draft.cache_valid_local = false;
        draft.cache_methods_local = false;
        draft.cache_lock_local = false;
        draft.cache_lock_timeout_local = false;
        draft.cache_lock_age_local = false;
        draft.cache_stale_local = false;
        draft.cache_stale_off_local = false;
        draft.bypass_here = false;
        draft.no_cache_here = false;
        draft.min_uses_here = false;
        draft.revalidate_here = false;
        draft.background_update_here = false;
        draft.buffer_size_local = false;
        draft.buffers_local = false;
        draft.busy_buffers_size_local = false;
        draft.max_temp_file_size_local = false;
        draft.temp_file_write_size_local = false;
        draft.temp_path_local = false;
        draft.socket_rcvbuf_local = false;
        draft.socket_sndbuf_local = false;
        draft.send_lowat_local = false;
    }
    child
}

pub(super) fn is_app_pass(name: &str) -> bool {
    matches!(
        name,
        "fastcgi_pass" | "scgi_pass" | "uwsgi_pass" | "memcached_pass"
    )
}

pub(super) fn is_app_directive(name: &str) -> bool {
    let Some((family, _)) = name.split_once('_') else {
        return false;
    };
    matches!(family, "fastcgi" | "scgi" | "uwsgi" | "memcached")
}

pub(super) fn proto_mut<'a>(draft: &'a mut AppsDraft, family: &str) -> Option<&'a mut ProtoDraft> {
    match family {
        "fastcgi" => Some(&mut draft.fastcgi),
        "scgi" => Some(&mut draft.scgi),
        "uwsgi" => Some(&mut draft.uwsgi),
        "memcached" => Some(&mut draft.memcached),
        _ => None,
    }
}

pub(super) fn apply_app(
    name: &str,
    args: &[String],
    placed: &Placed,
    apps: &mut AppsDraft,
    known: &HashSet<String>,
    base: &Path,
) -> Result<(), ConfigError> {
    let Some((family, tail)) = name.split_once('_') else {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    };
    let Some(draft) = proto_mut(apps, family) else {
        return Err(placed.invalid(format!("директива {name} не в этом блоке")));
    };
    match tail {
        "pass" => Err(placed.invalid(format!("директива {name} не в этом блоке"))),
        "connect_timeout" => {
            draft.connect = Some(proxy_time(name, args, placed)?);
            Ok(())
        }
        "read_timeout" => {
            draft.read = Some(proxy_time(name, args, placed)?);
            Ok(())
        }
        "send_timeout" => {
            draft.send = Some(proxy_time(name, args, placed)?);
            Ok(())
        }
        "next_upstream" => parse_app_next(name, args, placed, draft, family),
        "intercept_errors" if is_app_http_proto(family) => app_flag_once(
            &mut draft.intercept_errors,
            &mut draft.intercept_errors_local,
            name,
            args,
            placed,
        ),
        "pass_request_headers" if is_app_http_proto(family) => app_flag_once(
            &mut draft.pass_request_headers,
            &mut draft.pass_request_headers_local,
            name,
            args,
            placed,
        ),
        "pass_request_body" if is_app_http_proto(family) => app_flag_once(
            &mut draft.pass_request_body,
            &mut draft.pass_request_body_local,
            name,
            args,
            placed,
        ),
        "next_upstream_timeout" if is_app_http_proto(family) || family == "memcached" => {
            if draft.next_upstream_timeout_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            let value = parse_time(&text)
                .map_err(|_| placed.invalid(format!("{name}: не время ({text})")))?;
            draft.next_upstream_timeout = Some(value);
            draft.next_upstream_timeout_local = true;
            Ok(())
        }
        "next_upstream_tries" if is_app_http_proto(family) || family == "memcached" => {
            if draft.next_upstream_tries_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: не число ({text})")));
            }
            let value: u32 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: не число ({text})")))?;
            draft.next_upstream_tries = Some(value);
            draft.next_upstream_tries_local = true;
            Ok(())
        }
        "param" if family != "memcached" => {
            let (param, value, if_not_empty) = parse_app_param(name, args, placed, known)?;
            draft.params.push((param, value, if_not_empty));
            Ok(())
        }
        "hide_header" if family != "memcached" => {
            let field = one_string(args, placed)?;
            if !header_token(&field) {
                return Err(placed.invalid(format!("{name}: имя")));
            }
            draft.hide.push(field.to_ascii_lowercase());
            Ok(())
        }
        "key" if family == "memcached" => {
            let text = one_string(args, placed)?;
            let template = vars::parse_template(&text, false, known)
                .map_err(|err| placed.invalid(format!("{name}: {err}")))?;
            draft.key = Some(template);
            Ok(())
        }
        "gzip_flag" if family == "memcached" => {
            if draft.gzip_flag_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: не число ({text})")));
            }
            let value: u32 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: не число 0..4294967295 ({text})")))?;
            draft.gzip_flag = Some(value);
            draft.gzip_flag_local = true;
            Ok(())
        }
        "bind" if family == "memcached" => {
            if draft.bind_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            if args.is_empty() {
                return Err(placed.invalid(format!("{name}: адрес или off")));
            }
            if args[0] == "off" {
                if args.len() != 1 {
                    return Err(placed.invalid(format!("{name}: off без параметров")));
                }
                draft.bind = Some(None);
            } else {
                if args.len() > 1 {
                    return Err(placed.invalid(format!(
                        "{name}: параметр {} не поддерживается (transparent не реализован)",
                        args[1]
                    )));
                }
                draft.bind = Some(Some(parse_literal_bind(name, &args[0], placed)?));
            }
            draft.bind_local = true;
            Ok(())
        }
        "socket_keepalive" if family == "memcached" => app_flag_once(
            &mut draft.socket_keepalive,
            &mut draft.socket_keepalive_local,
            name,
            args,
            placed,
        ),
        "index" if family == "fastcgi" => {
            if draft.index_local {
                return Err(placed.invalid("fastcgi_index повторяется"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("fastcgi_index: одно имя")),
            };
            if text.is_empty()
                || text.bytes().any(|byte| {
                    byte.is_ascii_control() || byte == b'/' || byte == b'\\' || byte == b'$'
                })
            {
                return Err(placed.invalid("fastcgi_index: имя файла"));
            }
            draft.index = Some(text);
            draft.index_local = true;
            Ok(())
        }
        "split_path_info" if family == "fastcgi" => {
            if draft.split_local {
                return Err(placed.invalid("fastcgi_split_path_info повторяется"));
            }
            let text = match args {
                [value] => value.clone(),
                _ => return Err(placed.invalid("fastcgi_split_path_info: одно выражение")),
            };
            let pattern = vars::compile_pattern(&text, false)
                .map_err(|err| placed.invalid(format!("fastcgi_split_path_info: {err}")))?;
            if pattern.captures_len() != 3 {
                return Err(placed.invalid(format!(
                    "fastcgi_split_path_info: нужно ровно 2 группы ({text})"
                )));
            }
            draft.split = Some(pattern);
            draft.split_local = true;
            Ok(())
        }
        "keep_conn" if family == "fastcgi" => {
            if draft.keep_conn_local {
                return Err(placed.invalid("fastcgi_keep_conn повторяется"));
            }
            draft.keep_conn = Some(on_off(args, placed, name)?);
            draft.keep_conn_local = true;
            Ok(())
        }
        "buffering"
            if family == "fastcgi"
                || family == "scgi"
                || family == "uwsgi"
                || family == "memcached" =>
        {
            app_flag_once(
                &mut draft.buffering,
                &mut draft.buffering_local,
                name,
                args,
                placed,
            )
        }
        "buffer_size" if is_app_http_proto(family) => {
            if draft.buffer_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            draft.buffer_size = Some(proxy_buffer_size(name, args, placed)?);
            draft.buffer_size_local = true;
            Ok(())
        }
        "buffers" if is_app_http_proto(family) => {
            if draft.buffers_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            let [number, size] = args else {
                return Err(placed.invalid(format!("{name}: число и размер")));
            };
            let number = parse_u32(number).map_err(|_| {
                placed.invalid(format!("{name}: неверное число буферов ({number})"))
            })?;
            if number == 0 {
                return Err(placed.invalid(format!("{name}: число буферов 0")));
            }
            let size = parse_size(size)
                .map_err(|_| placed.invalid(format!("{name}: не размер буфера ({size})")))?;
            if size == 0 {
                return Err(placed.invalid(format!("{name}: размер буфера 0")));
            }
            let count = usize::try_from(number)
                .map_err(|_| placed.invalid(format!("{name}: слишком много буферов")))?;
            let size = usize::try_from(size)
                .map_err(|_| placed.invalid(format!("{name}: слишком большой буфер")))?;
            draft.buffers_count = Some(count);
            draft.buffers_size = Some(size);
            draft.buffers_local = true;
            Ok(())
        }
        "busy_buffers_size" if is_app_http_proto(family) => {
            if draft.busy_buffers_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            draft.busy_buffers_size = Some(proxy_buffer_size(name, args, placed)?);
            draft.busy_buffers_size_local = true;
            Ok(())
        }
        "max_temp_file_size" if is_app_http_proto(family) => {
            if draft.max_temp_file_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            let [value] = args else {
                return Err(placed.invalid(format!("{name}: один размер")));
            };
            if value == "off" {
                return Err(placed.invalid(format!("{name}: не размер (off)")));
            }
            let size = parse_size(value)
                .map_err(|_| placed.invalid(format!("{name}: не размер ({value})")))?;
            draft.max_temp_file_size = Some(size);
            draft.max_temp_file_size_local = true;
            Ok(())
        }
        "temp_file_write_size" if is_app_http_proto(family) => {
            if draft.temp_file_write_size_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            draft.temp_file_write_size = Some(proxy_buffer_size(name, args, placed)?);
            draft.temp_file_write_size_local = true;
            Ok(())
        }
        "socket_rcvbuf" if is_app_http_proto(family) => app_socket_size_once(
            &mut draft.socket_rcvbuf,
            &mut draft.socket_rcvbuf_local,
            name,
            args,
            placed,
        ),
        "socket_sndbuf" if is_app_http_proto(family) => app_socket_size_once(
            &mut draft.socket_sndbuf,
            &mut draft.socket_sndbuf_local,
            name,
            args,
            placed,
        ),
        "send_lowat" if is_app_http_proto(family) => app_socket_size_once(
            &mut draft.send_lowat,
            &mut draft.send_lowat_local,
            name,
            args,
            placed,
        ),
        "temp_path" if is_app_http_proto(family) => {
            if draft.temp_path_local {
                return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
            }
            if args.is_empty() || args.len() > 4 {
                return Err(
                    placed.invalid(format!("{name}: путь и до трёх уровней каталогов (1..3)"))
                );
            }
            reject_var_path(&args[0], placed, name)?;
            let path = config_file(base, &args[0], placed, name)?;
            let mut levels = Vec::new();
            for level in &args[1..] {
                let value = parse_u32(level)
                    .map_err(|_| placed.invalid(format!("{name}: неверный уровень ({level})")))?;
                if !(1..=3).contains(&value) {
                    return Err(placed.invalid(format!("{name}: уровень вне 1..3 ({level})")));
                }
                levels.push(value as usize);
            }
            draft.temp_path = Some((path, levels));
            draft.temp_path_local = true;
            Ok(())
        }
        "request_buffering" if is_app_http_proto(family) => app_flag_once(
            &mut draft.request_buffering,
            &mut draft.request_buffering_local,
            name,
            args,
            placed,
        ),
        "ignore_headers" if is_app_http_proto(family) => {
            if args.is_empty() {
                return Err(placed.invalid(format!("{name}: field ...")));
            }
            let mut mask = 0u32;
            for arg in args {
                let Some(bit) = crate::proxy::ignore_header_bit(arg) else {
                    return Err(placed.invalid(format!("{name}: {arg}")));
                };
                mask |= bit;
            }
            if !draft.ignore_headers_local {
                draft.ignore_headers = 0;
                draft.ignore_headers_local = true;
            }
            draft.ignore_headers |= mask;
            Ok(())
        }
        "cache_path" if is_app_http_proto(family) => {
            Err(placed.invalid(format!("директива {name} не в этом блоке")))
        }
        "cache" if is_app_http_proto(family) => parse_app_cache(name, args, placed, draft),
        "cache_key" if is_app_http_proto(family) => {
            if draft.cache_key_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            draft.cache_key = Some(parse_cache_key(&text, known, placed)?);
            draft.cache_key_local = true;
            Ok(())
        }
        "cache_valid" if is_app_http_proto(family) => {
            parse_app_cache_valid(name, args, placed, draft)
        }
        "cache_methods" if is_app_http_proto(family) => {
            parse_app_cache_methods(name, args, placed, draft)
        }
        "cache_lock" if is_app_http_proto(family) => app_flag_once(
            &mut draft.cache_lock,
            &mut draft.cache_lock_local,
            name,
            args,
            placed,
        ),
        "cache_lock_timeout" if is_app_http_proto(family) => {
            if draft.cache_lock_timeout_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            draft.cache_lock_timeout = Some(cache_lock_time(name, args, placed)?);
            draft.cache_lock_timeout_local = true;
            Ok(())
        }
        "cache_lock_age" if is_app_http_proto(family) => {
            if draft.cache_lock_age_local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            draft.cache_lock_age = Some(cache_lock_time(name, args, placed)?);
            draft.cache_lock_age_local = true;
            Ok(())
        }
        "cache_use_stale" if is_app_http_proto(family) => {
            parse_app_cache_stale(name, args, placed, draft)
        }
        "cache_bypass" if is_app_http_proto(family) => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_bypass,
            &mut draft.bypass_here,
        ),
        "no_cache" if is_app_http_proto(family) => parse_cache_predicate(
            name,
            args,
            placed,
            known,
            &mut draft.cache_no_cache,
            &mut draft.no_cache_here,
        ),
        "cache_min_uses" if is_app_http_proto(family) => {
            if draft.min_uses_here {
                return Err(placed.invalid(format!("{name}: директива уже задана")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: целое число")));
            }
            let value: u64 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: целое число")))?;
            draft.cache_min_uses = Some(value);
            draft.min_uses_here = true;
            Ok(())
        }
        "cache_revalidate" if is_app_http_proto(family) => {
            if draft.revalidate_here {
                return Err(placed.invalid(format!("{name}: директива уже задана")));
            }
            draft.cache_revalidate = Some(on_off(args, placed, name)?);
            draft.revalidate_here = true;
            Ok(())
        }
        "cache_background_update" if is_app_http_proto(family) => {
            if draft.background_update_here {
                return Err(placed.invalid(format!("{name}: директива уже задана")));
            }
            draft.cache_background_update = Some(on_off(args, placed, name)?);
            draft.background_update_here = true;
            Ok(())
        }
        "modifier1" | "modifier2" if family == "uwsgi" => {
            let local = if tail == "modifier1" {
                &mut draft.modifier1_local
            } else {
                &mut draft.modifier2_local
            };
            if *local {
                return Err(placed.invalid(format!("{name} повторяется")));
            }
            let text = one_string(args, placed)?;
            if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
                return Err(placed.invalid(format!("{name}: не число 0..255 ({text})")));
            }
            let value: u16 = text
                .parse()
                .map_err(|_| placed.invalid(format!("{name}: не число 0..255 ({text})")))?;
            let value =
                u8::try_from(value).map_err(|_| placed.invalid(format!("{name}: вне 0..255")))?;
            if tail == "modifier1" {
                draft.modifier1 = Some(value);
            } else {
                draft.modifier2 = Some(value);
            }
            *local = true;
            Ok(())
        }
        _ => Err(placed.invalid(format!("{name} есть в nginx, у нас пока нет"))),
    }
}

/// The app protocols that share the HTTP upstream request/error policy:
/// FastCGI, SCGI and uWSGI. Memcached is a different protocol with its own
/// (smaller) directive set.
pub(super) fn is_app_http_proto(family: &str) -> bool {
    matches!(family, "fastcgi" | "scgi" | "uwsgi")
}

/// Historical nginr caps used when `*_buffer_size` / `*_buffers` are unset.
pub(super) const APP_DEFAULT_HEADER_BUFFER: usize = 64 * 1024;
pub(super) const APP_DEFAULT_BUFFERS_COUNT: usize = 8;
pub(super) const APP_DEFAULT_BUFFERS_SIZE: usize = 1024 * 1024;
pub(super) const APP_DEFAULT_REPLY_BUFFER: usize = 8 * 1024 * 1024;

pub(super) const APP_DEFAULT_MAX_TEMP_FILE_SIZE: u64 = 1024 * 1024 * 1024;

pub(super) fn default_app_temp_path(family: &str) -> Result<PathBuf, ConfigError> {
    crate::config::private_temp_dir(family).map_err(|error| {
        ConfigError::Invalid(format!(
            "{family}_temp_path: не удалось создать временный каталог: {error}"
        ))
    })
}

/// Merge buffer and temp-file directives like `ngx_http_proxy_merge_loc_conf`.
/// Checks run even when `*_buffering` is off.
type AppBufferMerge = (usize, usize, usize, u64, usize, PathBuf, Vec<usize>);

pub(super) fn merge_app_buffers(
    family: &str,
    proto: &ProtoDraft,
) -> Result<AppBufferMerge, ConfigError> {
    let buffer_size = proto.buffer_size.unwrap_or(APP_DEFAULT_HEADER_BUFFER);
    let (buffers_count, buffers_size, reply_buffer) =
        match (proto.buffers_count, proto.buffers_size) {
            (Some(count), Some(size)) => {
                let reply = count.checked_mul(size).ok_or_else(|| {
                    ConfigError::Invalid(format!("{family}_buffers: слишком большой буфер"))
                })?;
                (count, size, reply)
            }
            _ => (
                APP_DEFAULT_BUFFERS_COUNT,
                APP_DEFAULT_BUFFERS_SIZE,
                APP_DEFAULT_REPLY_BUFFER,
            ),
        };
    if buffers_count < 2 {
        return Err(ConfigError::Invalid(format!(
            "there must be at least 2 \"{family}_buffers\""
        )));
    }
    let size = buffer_size.max(buffers_size);
    let busy_buffers_size = proto
        .busy_buffers_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if busy_buffers_size < size {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_busy_buffers_size\" must be equal to or greater than the maximum of the value of \"{family}_buffer_size\" and one of the \"{family}_buffers\""
        )));
    }
    if busy_buffers_size > buffers_count.saturating_sub(1).saturating_mul(buffers_size) {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_busy_buffers_size\" must be less than the size of all \"{family}_buffers\" minus one buffer"
        )));
    }
    let temp_file_write_size = proto
        .temp_file_write_size
        .unwrap_or_else(|| size.saturating_mul(2));
    if temp_file_write_size < size {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_temp_file_write_size\" must be equal to or greater than the maximum of the value of \"{family}_buffer_size\" and one of the \"{family}_buffers\""
        )));
    }
    let max_temp_file_size = proto
        .max_temp_file_size
        .unwrap_or(APP_DEFAULT_MAX_TEMP_FILE_SIZE);
    if max_temp_file_size != 0 && max_temp_file_size < size as u64 {
        return Err(ConfigError::Invalid(format!(
            "\"{family}_max_temp_file_size\" must be equal to zero to disable temporary files usage or must be equal to or greater than the maximum of the value of \"{family}_buffer_size\" and one of the \"{family}_buffers\""
        )));
    }
    let (temp_path, temp_levels) = match proto.temp_path.clone() {
        Some((path, levels)) => (path, levels),
        None => (default_app_temp_path(family)?, vec![1, 2]),
    };
    Ok((
        buffer_size,
        reply_buffer,
        busy_buffers_size,
        max_temp_file_size,
        temp_file_write_size,
        temp_path,
        temp_levels,
    ))
}

/// One size for `*_socket_rcvbuf`, `*_socket_sndbuf` and `*_send_lowat`.
/// `0` is valid and cancels an inherited non-zero value.
pub(super) fn app_socket_size_once(
    slot: &mut Option<usize>,
    local: &mut bool,
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if *local {
        return Err(placed.invalid(format!("{name}: директива уже задана на этом уровне")));
    }
    let [value] = args else {
        return Err(placed.invalid(format!("{name}: один размер")));
    };
    if value == "off" {
        return Err(placed.invalid(format!("{name}: не размер (off)")));
    }
    let size =
        parse_size(value).map_err(|_| placed.invalid(format!("{name}: не размер ({value})")))?;
    let size = usize::try_from(size)
        .map_err(|_| placed.invalid(format!("{name}: слишком большой размер")))?;
    *slot = Some(size);
    *local = true;
    Ok(())
}

/// on|off directive that may appear only once per context level, inherited
/// from the parent otherwise (nginx's ngx_conf_set_flag_slot duplicate rule).
pub(super) fn app_flag_once(
    slot: &mut Option<bool>,
    local: &mut bool,
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<(), ConfigError> {
    if *local {
        return Err(placed.invalid(format!("{name} повторяется")));
    }
    *slot = Some(on_off(args, placed, name)?);
    *local = true;
    Ok(())
}

pub(super) fn parse_app_next(
    name: &str,
    args: &[String],
    placed: &Placed,
    draft: &mut ProtoDraft,
    family: &str,
) -> Result<(), ConfigError> {
    if args.is_empty() {
        return Err(placed.invalid(format!("{name} без аргументов")));
    }
    let memcached = family == "memcached";
    if !draft.next_upstream_local {
        // First occurrence at this level replaces the inherited bitmask.
        draft.next_error = false;
        draft.next_timeout = false;
        draft.next_non_idempotent = false;
        draft.next_invalid_header = false;
        draft.next_invalid_response = false;
        draft.next_not_found = false;
        draft.next_off = false;
        draft.next_upstream_local = true;
    }
    if args.iter().any(|arg| arg == "off") {
        if args.len() != 1 {
            return Err(placed.invalid(format!("{name}: off отдельно")));
        }
        draft.next_error = false;
        draft.next_timeout = false;
        draft.next_non_idempotent = false;
        draft.next_invalid_header = false;
        draft.next_invalid_response = false;
        draft.next_not_found = false;
        draft.next_off = true;
        return Ok(());
    }
    for arg in args {
        match arg.as_str() {
            "error" => draft.next_error = !draft.next_off,
            "timeout" => draft.next_timeout = !draft.next_off,
            "non_idempotent" if !memcached => draft.next_non_idempotent = !draft.next_off,
            "invalid_header" if !memcached => draft.next_invalid_header = !draft.next_off,
            "invalid_response" if memcached => draft.next_invalid_response = !draft.next_off,
            "not_found" if memcached => draft.next_not_found = !draft.next_off,
            _ => return Err(placed.invalid(format!("{arg} есть в nginx, у нас пока нет"))),
        }
    }
    Ok(())
}

pub(super) fn parse_app_param(
    name: &str,
    args: &[String],
    placed: &Placed,
    known: &HashSet<String>,
) -> Result<(String, vars::Template, bool), ConfigError> {
    let (param, value, if_not_empty) = match args {
        [param, value] => (param, value, false),
        [param, value, flag] if flag.as_str() == "if_not_empty" => (param, value, true),
        // `fastcgi_param name value if_not_empty;` — единственный допустимый
        // третий аргумент (nginx ngx_http_upstream_param_set_slot). Любой
        // другой (и другое число аргументов) отвергается при загрузке.
        [_, _, other] => {
            return Err(placed.invalid(format!("{name}: третий аргумент — if_not_empty ({other})")))
        }
        _ => return Err(placed.invalid(format!("{name}: имя и значение"))),
    };
    if param.is_empty()
        || !param
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return Err(placed.invalid(format!("{name}: имя")));
    }
    if value
        .bytes()
        .any(|byte| byte == b'\r' || byte == b'\n' || byte == 0)
    {
        return Err(placed.invalid(format!("{name}: перевод строки в значении")));
    }
    let template = vars::parse_template(value, false, known)
        .map_err(|err| placed.invalid(format!("{name}: {err}")))?;
    Ok((param.clone(), template, if_not_empty))
}

pub(super) fn parse_app_pass_into(
    name: &str,
    args: &[String],
    placed: &Placed,
    location: &mut BuiltLocation,
) -> Result<(), ConfigError> {
    if let Some(existing) = &location.app {
        if existing.directive == name {
            return Err(placed.invalid(format!("{name} повторяется")));
        }
        return Err(placed.invalid(format!("{name} вместе с {}", existing.directive)));
    }
    if location.pass.is_some() {
        return Err(placed.invalid(format!("{name} вместе с proxy_pass")));
    }
    if location.grpc.is_some() {
        return Err(placed.invalid(format!("{name} вместе с grpc_pass")));
    }
    location.app = Some(parse_app_pass(name, args, placed)?);
    Ok(())
}

pub(super) fn parse_app_pass(
    name: &str,
    args: &[String],
    placed: &Placed,
) -> Result<ParsedApp, ConfigError> {
    let raw = one_string(args, placed)?;
    if raw.contains('$') {
        return Err(placed.invalid(format!("переменные в {name} есть в nginx, у нас пока нет")));
    }
    let (directive, kind) = match name {
        "fastcgi_pass" => ("fastcgi_pass", crate::apps::Kind::Fastcgi),
        "scgi_pass" => ("scgi_pass", crate::apps::Kind::Scgi),
        "uwsgi_pass" => ("uwsgi_pass", crate::apps::Kind::Uwsgi),
        "memcached_pass" => ("memcached_pass", crate::apps::Kind::Memcached),
        _ => return Err(placed.invalid(format!("директива {name} не в этом блоке"))),
    };
    let target = if let Some(path) = unix_socket_suffix(&raw) {
        // Unix-сокет поддерживают все три HTTP-протокола приложений
        // (ngx_http_{fastcgi,scgi,uwsgi}_module, like nginx); memcached
        // сохраняет прежний отказ.
        if kind == crate::apps::Kind::Memcached {
            return Err(placed.invalid(format!("{name}: unix есть в nginx, у нас пока нет")));
        }
        if path.is_empty()
            || !path.starts_with('/')
            || path
                .bytes()
                .any(|byte| byte == 0 || byte.is_ascii_control())
        {
            return Err(placed.invalid(format!("{name}: unix:/путь к сокету")));
        }
        AppTarget::Unix(PathBuf::from(path))
    } else if let Ok(addr) = app_socket(&raw) {
        AppTarget::Addr(addr)
    } else if raw.parse::<IpAddr>().is_ok() {
        return Err(placed.invalid(format!("{name}: адрес или upstream")));
    } else if let Some((host, Some(port))) = hostname_with_port(&raw) {
        // Прямое имя хоста (`fastcgi_pass php-fpm:9000`): разрешается
        // системным resolver'ом при загрузке конфига, как в upstream server.
        AppTarget::Host { host, port }
    } else if upstream_name(&raw) {
        AppTarget::Name(raw)
    } else {
        return Err(placed.invalid(format!("{name}: адрес или upstream")));
    };
    Ok(ParsedApp {
        directive,
        kind,
        target,
    })
}

/// `unix:/path` prefix (case-insensitive scheme, like the pass directives).
pub(super) fn unix_socket_suffix(raw: &str) -> Option<&str> {
    raw.get(..5)
        .filter(|prefix| prefix.eq_ignore_ascii_case("unix:"))
        .map(|_| &raw[5..])
}

pub(super) fn app_socket(text: &str) -> Result<SocketAddr, ()> {
    // Numeric `ip:port` / `[ipv6]:port`. Everything else (including
    // `localhost`) goes through `hostname_with_port` and the startup system
    // resolver below, like a plain nginx fastcgi_pass hostname.
    text.parse::<SocketAddr>().map_err(|_| ())
}

pub(super) fn app_host_label(target: &AppTarget) -> String {
    match target {
        AppTarget::Addr(addr) => addr.to_string(),
        AppTarget::Unix(path) => format!("unix:{}", path.display()),
        AppTarget::Name(name) => name.clone(),
        AppTarget::Host { host, port } => format!("{host}:{port}"),
    }
}

pub(super) fn build_app(
    parsed: ParsedApp,
    draft: &AppsDraft,
    upstreams: &BTreeMap<String, Arc<Group>>,
    caches: &BTreeMap<String, Arc<CacheZone>>,
    root: Option<String>,
) -> Result<crate::apps::App, ConfigError> {
    let proto = match parsed.kind {
        crate::apps::Kind::Fastcgi => &draft.fastcgi,
        crate::apps::Kind::Scgi => &draft.scgi,
        crate::apps::Kind::Uwsgi => &draft.uwsgi,
        crate::apps::Kind::Memcached => &draft.memcached,
    };
    let host_label = app_host_label(&parsed.target);
    let (addrs, group) = match parsed.target {
        AppTarget::Addr(addr) => (vec![crate::apps::Endpoint::Tcp(addr)], None),
        AppTarget::Unix(path) => (vec![crate::apps::Endpoint::Unix(path)], None),
        AppTarget::Name(name) => {
            let group = upstreams
                .get(name.as_str())
                .cloned()
                .ok_or_else(|| ConfigError::Invalid(format!("нет upstream {name}")))?;
            let addrs = group.live_endpoints();
            (addrs, Some(group))
        }
        AppTarget::Host { host, port } => {
            // Как upstream server/proxy_pass без resolver: системный
            // resolver один раз на конфигурацию, все A/AAAA (IPv4 сначала).
            let addrs = os_resolve_host(&host, port).map_err(|err| {
                ConfigError::Invalid(format!("не удалось разрешить {host}: {err}"))
            })?;
            if addrs.is_empty() {
                return Err(ConfigError::Invalid(format!(
                    "имя {host} не разрешается в адрес"
                )));
            }
            (
                addrs.into_iter().map(crate::apps::Endpoint::Tcp).collect(),
                None,
            )
        }
    };
    let seconds = Duration::from_secs(60);
    let params = proto
        .params
        .iter()
        .map(|(name, value, if_not_empty)| crate::apps::Param {
            name: name.clone(),
            value: value.clone(),
            if_not_empty: *if_not_empty,
        })
        .collect();
    let (cache, cache_key, cache_valid, cache_methods) = if matches!(
        parsed.kind,
        crate::apps::Kind::Fastcgi | crate::apps::Kind::Scgi | crate::apps::Kind::Uwsgi
    ) {
        let cache = match &proto.cache_zone {
            Some(None) | None => None,
            Some(Some(name)) => Some(
                caches
                    .get(name)
                    .cloned()
                    .ok_or_else(|| ConfigError::Invalid(format!("нет zone {name}")))?,
            ),
        };
        (
            cache,
            proto
                .cache_key
                .clone()
                .unwrap_or_else(crate::proxy::default_cache_key),
            proto.cache_valid.clone(),
            crate::proxy::cache_methods(&proto.cache_methods),
        )
    } else {
        (
            None,
            crate::proxy::default_cache_key(),
            Vec::new(),
            crate::proxy::cache_methods(&None),
        )
    };
    let (
        header_buffer_size,
        reply_buffer_size,
        busy_buffers_size,
        max_temp_file_size,
        temp_file_write_size,
        temp_path,
        temp_levels,
    ) = match parsed.kind {
        crate::apps::Kind::Fastcgi => merge_app_buffers("fastcgi", proto)?,
        crate::apps::Kind::Scgi => merge_app_buffers("scgi", proto)?,
        crate::apps::Kind::Uwsgi => merge_app_buffers("uwsgi", proto)?,
        crate::apps::Kind::Memcached => (
            APP_DEFAULT_HEADER_BUFFER,
            APP_DEFAULT_REPLY_BUFFER,
            APP_DEFAULT_HEADER_BUFFER.saturating_mul(2),
            0,
            APP_DEFAULT_HEADER_BUFFER.saturating_mul(2),
            default_app_temp_path("memcached")?,
            vec![1, 2],
        ),
    };
    Ok(crate::apps::open(crate::apps::Spec {
        kind: parsed.kind,
        addrs,
        params,
        hide: proto.hide.clone(),
        key: proto.key.clone(),
        index: proto.index.clone(),
        split: proto.split.clone(),
        root,
        connect_timeout: proto.connect.unwrap_or(seconds),
        read_timeout: proto.read.unwrap_or(seconds),
        send_timeout: proto.send.unwrap_or(seconds),
        next_error: proto.next_error,
        next_timeout: proto.next_timeout,
        next_non_idempotent: proto.next_non_idempotent,
        next_invalid_header: proto.next_invalid_header,
        intercept_errors: proto.intercept_errors.unwrap_or(false),
        next_upstream_timeout: proto.next_upstream_timeout.unwrap_or(Duration::ZERO),
        next_upstream_tries: proto.next_upstream_tries.unwrap_or(0),
        pass_request_headers: proto.pass_request_headers.unwrap_or(true),
        pass_request_body: proto.pass_request_body.unwrap_or(true),
        keep_conn: proto.keep_conn.unwrap_or(false),
        buffering: proto.buffering.unwrap_or(true),
        request_buffering: proto.request_buffering.unwrap_or(true),
        ignore_headers: proto.ignore_headers,
        modifier1: proto.modifier1.unwrap_or(0),
        modifier2: proto.modifier2.unwrap_or(0),
        gzip_flag: proto.gzip_flag.unwrap_or(0),
        bind: proto.bind.flatten(),
        socket_keepalive: proto.socket_keepalive.unwrap_or(false),
        next_invalid_response: proto.next_invalid_response,
        next_not_found: proto.next_not_found,
        group,
        host_label,
        cache,
        cache_key,
        cache_valid,
        cache_methods,
        cache_lock: proto.cache_lock.unwrap_or(false),
        cache_lock_timeout: proto.cache_lock_timeout.unwrap_or(Duration::from_secs(5)),
        cache_lock_age: proto.cache_lock_age.unwrap_or(Duration::from_secs(5)),
        cache_stale_error: proto.cache_stale_error,
        cache_stale_timeout: proto.cache_stale_timeout,
        cache_stale_invalid_header: proto.cache_stale_invalid_header,
        cache_stale_updating: proto.cache_stale_updating,
        cache_stale_http_500: proto.cache_stale_http_500,
        cache_stale_http_502: proto.cache_stale_http_502,
        cache_stale_http_503: proto.cache_stale_http_503,
        cache_stale_http_504: proto.cache_stale_http_504,
        cache_stale_http_403: proto.cache_stale_http_403,
        cache_stale_http_404: proto.cache_stale_http_404,
        cache_stale_http_429: proto.cache_stale_http_429,
        cache_bypass: proto.cache_bypass.clone(),
        cache_no_cache: proto.cache_no_cache.clone(),
        cache_min_uses: proto.cache_min_uses.unwrap_or(1),
        cache_revalidate: proto.cache_revalidate.unwrap_or(false),
        cache_background_update: proto.cache_background_update.unwrap_or(false),
        header_buffer_size,
        reply_buffer_size,
        busy_buffers_size,
        max_temp_file_size,
        temp_file_write_size,
        temp_path,
        temp_levels,
        socket_rcvbuf: proto.socket_rcvbuf.unwrap_or(0),
        socket_sndbuf: proto.socket_sndbuf.unwrap_or(0),
        send_lowat: proto.send_lowat.unwrap_or(0),
    }))
}
